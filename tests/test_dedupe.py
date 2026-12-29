"""Slice 3 tests: within-run dedupe, multi-input merge, and hardening guards."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from findings_normalizer.cli import (
    EXIT_INPUT_ERROR,
    EXIT_OK,
    EXIT_USAGE_ERROR,
    main,
)
from findings_normalizer.dedupe import (
    EXT_DEDUPE_INPUT_COUNT,
    EXT_DEDUPE_REMOVED,
    dedupe_envelope,
    dedupe_envelope_with_stats,
    dedupe_findings,
)
from findings_normalizer.parsers.trivy import parse_trivy_dict
from findings_normalizer.schema import (
    build_envelope,
    compute_evidence_hash,
    compute_finding_id,
    normalize_rfc3339_utc,
    serialize_envelope,
    strict_json_loads,
    validate_envelope,
)

TESTS_DIR = Path(__file__).resolve().parent
FIXTURES = TESTS_DIR / "fixtures"


def _make_finding(
    *,
    scanner_name: str = "synthetic-sast",
    scanner_version: str = "1.0.0",
    rule_id: str = "SYN-001",
    rule_version: str | None = "1.0.0",
    path: str = "src/app.py",
    start_line: int | None = 10,
    start_column: int | None = None,
    end_line: int | None = None,
    purl: str | None = None,
    method: str | None = None,
    endpoint: str | None = None,
    snippet: str = "risky_call(x)",
    severity: str = "high",
    confidence: str = "medium",
    message: str | None = "Synthetic issue.",
    fingerprint: dict[str, str] | None = None,
    ingested_at: str = "2026-12-28T12:00:00Z",
) -> dict:
    location: dict = {"path": path}
    if start_line is not None:
        location["start_line"] = start_line
    if start_column is not None:
        location["start_column"] = start_column
    if end_line is not None:
        location["end_line"] = end_line
    if purl is not None:
        location["purl"] = purl
    if method is not None:
        location["method"] = method
    if endpoint is not None:
        location["endpoint"] = endpoint

    evidence_hash = compute_evidence_hash(
        snippet=snippet,
        rule_id=rule_id,
        location=location,
    )
    finding_id = compute_finding_id(
        scanner_name=scanner_name,
        rule_id=rule_id,
        rule_version=rule_version,
        location=location,
        evidence_hash=evidence_hash,
    )
    finding: dict = {
        "envelope_version": "0",
        "finding_id": finding_id,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "severity": severity,
        "location": location,
        "evidence_hash": evidence_hash,
        "confidence": confidence,
        "scanner": {
            "name": scanner_name,
            "version": scanner_version,
            "output_dialect": "sarif-2.1.0",
            "dialect_version": "2.1.0",
        },
        "timestamps": {
            "ingested_at": ingested_at,
        },
    }
    if message is not None:
        finding["message"] = message
    if fingerprint is not None:
        finding["fingerprint"] = fingerprint
    return finding


def test_exact_duplicate_collapses_and_records_counts() -> None:
    f1 = _make_finding(severity="low", confidence="low", message=None)
    f2 = _make_finding(
        severity="high",
        confidence="medium",
        message="Higher severity duplicate.",
        fingerprint={"primaryLocationLineHash": "abc:1"},
    )
    f3 = _make_finding(severity="medium", confidence="high", message="Other copy.")

    env = build_envelope(
        pack_name="sarif-2.1.0",
        pack_version="0.1.0",
        findings=[f1, f2, f3],
    )
    deduped, stats = dedupe_envelope_with_stats(env)

    assert stats.input_count == 3
    assert stats.removed == 2
    assert stats.kept == 1
    assert deduped[EXT_DEDUPE_INPUT_COUNT] == 3
    assert deduped[EXT_DEDUPE_REMOVED] == 2
    assert len(deduped["findings"]) == 1
    assert deduped["findings"][0]["severity"] == "high"
    assert deduped["findings"][0]["confidence"] == "medium"
    assert deduped["findings"][0]["message"] == "Higher severity duplicate."
    assert deduped["findings"][0]["fingerprint"] == {"primaryLocationLineHash": "abc:1"}
    assert validate_envelope(deduped) == []


def test_survivor_backfills_missing_message_and_fingerprint_order_independently() -> (
    None
):
    winner_missing_meta = _make_finding(
        severity="critical",
        confidence="high",
        message=None,
        fingerprint=None,
    )
    loser_with_msg_b = _make_finding(
        severity="medium",
        confidence="low",
        message="z-message",
        fingerprint={"k": "z"},
    )
    loser_with_msg_a = _make_finding(
        severity="low",
        confidence="high",
        message="a-message",
        fingerprint={"k": "a"},
    )

    out_1, _ = dedupe_findings(
        [winner_missing_meta, loser_with_msg_b, loser_with_msg_a]
    )
    out_2, _ = dedupe_findings(
        [loser_with_msg_a, winner_missing_meta, loser_with_msg_b]
    )

    assert out_1 == out_2
    assert len(out_1) == 1
    assert out_1[0]["severity"] == "critical"
    assert out_1[0]["message"] == "a-message"
    assert out_1[0]["fingerprint"] == {"k": "a"}


def test_path_normalization_merges_equivalent_paths_and_handles_symlinks(
    tmp_path: Path,
) -> None:
    f_posix = _make_finding(path="src/app.py")
    f_backslash = _make_finding(path="src\\app.py")
    f_dot = _make_finding(path="./src//app.py")
    f_uri = _make_finding(path="file:///workspace/src/app.py")

    deduped, stats = dedupe_findings(
        [f_posix, f_backslash, f_dot, f_uri],
        repo_root="/workspace",
    )
    assert stats.input_count == 4
    assert stats.removed == 3
    assert len(deduped) == 1
    assert deduped[0]["location"]["path"] == "src/app.py"
    assert deduped[0]["finding_id"] == f_posix["finding_id"]

    # MAJOR-2: even when winner originally had an unnormalized path, survivor
    # location.path is normalized and finding_id is recomputed consistently.
    f_win_unnorm = _make_finding(
        path="src\\app.py", severity="critical", confidence="high"
    )
    f_lose_norm = _make_finding(path="src/app.py", severity="low", confidence="low")
    norm_out, norm_stats = dedupe_findings(
        [f_win_unnorm, f_lose_norm], repo_root="/workspace"
    )
    assert norm_stats.removed == 1
    assert norm_out[0]["severity"] == "critical"
    assert norm_out[0]["location"]["path"] == "src/app.py"
    assert norm_out[0]["finding_id"] == compute_finding_id(
        scanner_name=norm_out[0]["scanner"]["name"],
        rule_id=norm_out[0]["rule_id"],
        rule_version=norm_out[0]["rule_version"],
        location=norm_out[0]["location"],
        evidence_hash=norm_out[0]["evidence_hash"],
    )
    assert norm_out[0]["finding_id"] != f_win_unnorm["finding_id"]
    re_out, re_stats = dedupe_findings(norm_out, repo_root="/workspace")
    assert re_stats.removed == 0
    assert re_out == norm_out

    # resolve_symlinks=True requires explicit repo_root.
    with pytest.raises(ValueError, match="requires an explicit repo_root"):
        dedupe_findings([f_posix], resolve_symlinks=True)

    # Test confined symlink collapse when explicitly opted in.
    real_dir = tmp_path / "src"
    real_dir.mkdir()
    real_file = real_dir / "app.py"
    real_file.write_text("x = 1\n", encoding="utf-8")
    link_file = tmp_path / "alias.py"
    try:
        link_file.symlink_to(real_file)
    except OSError:
        pytest.skip("Symlink creation not permitted in this environment")

    f_real = _make_finding(path="src/app.py")
    f_link = _make_finding(path="alias.py")

    # Default resolve_symlinks=False MUST NOT merge.
    kept_default, stats_default = dedupe_findings(
        [f_real, f_link], repo_root=str(tmp_path)
    )
    assert stats_default.removed == 0
    assert len(kept_default) == 2

    # Explicit resolve_symlinks=True collapses confined symlink.
    kept_sym, stats_sym = dedupe_findings(
        [f_real, f_link], repo_root=str(tmp_path), resolve_symlinks=True
    )
    assert stats_sym.removed == 1
    assert len(kept_sym) == 1

    # Escaping symlink is rejected.
    outside_file = tmp_path.parent / "outside_escape_test.py"
    outside_file.write_text("y = 2\n", encoding="utf-8")
    escape_link = tmp_path / "escape.py"
    try:
        escape_link.symlink_to(outside_file)
        with pytest.raises(ValueError, match="escapes repository root"):
            dedupe_findings(
                [_make_finding(path="escape.py")],
                repo_root=str(tmp_path),
                resolve_symlinks=True,
            )
    finally:
        if escape_link.is_symlink():
            escape_link.unlink()
        if outside_file.exists():
            outside_file.unlink()


@pytest.mark.parametrize(
    ("label", "other_kwargs"),
    [
        ("different_line", {"start_line": 11}),
        ("different_column", {"start_column": 5}),
        ("different_end_line", {"end_line": 12}),
        ("different_evidence_hash", {"snippet": "other_call(y)"}),
        ("different_rule_version", {"rule_version": "2.0.0"}),
        ("null_vs_versioned_rule", {"rule_version": None}),
        ("different_scanner_name", {"scanner_name": "other-sast"}),
        ("different_rule_id", {"rule_id": "SYN-002"}),
        ("different_directory_same_basename", {"path": "other/app.py"}),
        ("missing_start_line_vs_line_10", {"start_line": None}),
    ],
)
def test_near_duplicates_must_not_merge(label: str, other_kwargs: dict) -> None:
    base = _make_finding()
    other = _make_finding(**other_kwargs)
    deduped, stats = dedupe_findings([base, other])
    assert stats.removed == 0, label
    assert len(deduped) == 2, label


def test_dependency_and_endpoint_near_duplicates_must_not_merge() -> None:
    dep_a = _make_finding(
        path="requirements.txt",
        start_line=None,
        purl="pkg:pypi/example-a@1.0.0",
    )
    dep_b = _make_finding(
        path="requirements.txt",
        start_line=None,
        purl="pkg:pypi/example-b@1.0.0",
    )
    _, dep_stats = dedupe_findings([dep_a, dep_b])
    assert dep_stats.removed == 0

    ep_a = _make_finding(
        path="src/api.py",
        start_line=None,
        method="GET",
        endpoint="/v1/items",
    )
    ep_b = _make_finding(
        path="src/api.py",
        start_line=None,
        method="POST",
        endpoint="/v1/items",
    )
    ep_c = _make_finding(
        path="src/api.py",
        start_line=None,
        method="GET",
        endpoint="/v1/users",
    )
    _, ep_stats = dedupe_findings([ep_a, ep_b, ep_c])
    assert ep_stats.removed == 0


def test_dedupe_is_byte_identical_idempotent() -> None:
    f1 = _make_finding(severity="low")
    f2 = _make_finding(severity="high")
    f3 = _make_finding(rule_id="SYN-002", start_line=22)

    env = build_envelope(
        pack_name="sarif-2.1.0",
        pack_version="0.1.0",
        findings=[f1, f2, f3],
    )
    once, stats1 = dedupe_envelope_with_stats(env)
    assert stats1.input_count == 3
    assert stats1.removed == 1

    twice, stats2 = dedupe_envelope_with_stats(once)
    assert stats2.input_count == 2
    assert stats2.removed == 0
    assert serialize_envelope(twice) == serialize_envelope(once)
    assert serialize_envelope(dedupe_envelope(once)) == serialize_envelope(once)


def test_cli_single_input_dedupe(tmp_path: Path, capsys) -> None:
    sarif_data = json.loads(
        (FIXTURES / "sarif_basic.sarif.json").read_text(encoding="utf-8")
    )
    results = sarif_data["runs"][0]["results"]
    results.append(copy.deepcopy(results[0]))  # exact duplicate
    dup_file = tmp_path / "dup.sarif.json"
    dup_file.write_text(json.dumps(sarif_data), encoding="utf-8")

    out_file = tmp_path / "deduped.json"
    rc = main(
        [
            "--in",
            "sarif-2.1.0",
            str(dup_file),
            "--repo-root",
            "/workspace",
            "--dedupe",
            "--out",
            str(out_file),
        ]
    )
    assert rc == EXIT_OK
    err = capsys.readouterr().err
    assert "dedupe: input=5 removed=1 kept=4" in err

    env = json.loads(out_file.read_text(encoding="utf-8"))
    assert env[EXT_DEDUPE_INPUT_COUNT] == 5
    assert env[EXT_DEDUPE_REMOVED] == 1
    assert len(env["findings"]) == 4
    assert main(["validate", str(out_file)]) == EXIT_OK


def test_cli_multi_input_headline_demo_sarif_semgrep_trivy(
    tmp_path: Path, capsys
) -> None:
    sarif_in = str(FIXTURES / "sarif_basic.sarif.json")
    semgrep_in = str(FIXTURES / "semgrep_basic.json")
    trivy_in = str(FIXTURES / "trivy_basic.json")

    out1 = tmp_path / "combined1.json"
    out2 = tmp_path / "combined2.json"

    rc1 = main(
        [
            "--in",
            "sarif-2.1.0",
            sarif_in,
            "--in",
            "semgrep",
            semgrep_in,
            "--in",
            "trivy",
            trivy_in,
            "--repo-root",
            "/workspace",
            "--dedupe",
            "--out",
            str(out1),
        ]
    )
    assert rc1 == EXIT_OK
    captured1 = capsys.readouterr()
    assert captured1.out == ""
    assert "dedupe: input=13 removed=0 kept=13" in captured1.err

    # Reversed input order must emit identical bytes.
    rc2 = main(
        [
            "--in",
            "trivy",
            trivy_in,
            "--in",
            "semgrep",
            semgrep_in,
            "--in",
            "sarif-2.1.0",
            sarif_in,
            "--repo-root",
            "/workspace",
            "--dedupe",
            "--out",
            str(out2),
        ]
    )
    assert rc2 == EXIT_OK
    bytes1 = out1.read_bytes()
    bytes2 = out2.read_bytes()
    assert bytes1 == bytes2
    assert b"\r\n" not in bytes1

    combined = json.loads(bytes1.decode("utf-8"))
    assert combined["pack"]["name"] == "multi"
    assert combined[EXT_DEDUPE_INPUT_COUNT] == 13
    assert combined[EXT_DEDUPE_REMOVED] == 0
    assert {f["scanner"]["name"] for f in combined["findings"]} == {
        "synthetic-sast",
        "semgrep",
        "trivy",
    }
    assert main(["validate", str(out1)]) == EXIT_OK

    # Idempotence on the combined output.
    re_deduped, stats = dedupe_envelope_with_stats(combined, repo_root="/workspace")
    assert stats.removed == 0
    assert serialize_envelope(re_deduped).encode("utf-8") == bytes1


def test_cli_multi_input_usage_errors() -> None:
    sarif_in = str(FIXTURES / "sarif_basic.sarif.json")
    semgrep_in = str(FIXTURES / "semgrep_basic.json")

    assert (
        main(["--in", "sarif-2.1.0", sarif_in, "--in", "semgrep"]) == EXIT_USAGE_ERROR
    )
    assert (
        main(["--in", "sarif-2.1.0", "-", "--in", "semgrep", "-"]) == EXIT_USAGE_ERROR
    )
    assert (
        main(["--in", "sarif-2.1.0", sarif_in, "--in", "semgrep", semgrep_in, sarif_in])
        == EXIT_USAGE_ERROR
    )


def test_validate_envelope_rejects_trailing_newlines_and_cr() -> None:
    base_finding = _make_finding()
    base_env = build_envelope(
        pack_name="sarif-2.1.0",
        pack_version="0.1.0",
        findings=[base_finding],
    )
    assert validate_envelope(base_env) == []

    for suffix in ("\n", "\r"):
        env_fid = copy.deepcopy(base_env)
        env_fid["findings"][0]["finding_id"] += suffix
        assert validate_envelope(env_fid) != [], ("finding_id", repr(suffix))

        env_ev = copy.deepcopy(base_env)
        env_ev["findings"][0]["evidence_hash"] += suffix
        assert validate_envelope(env_ev) != [], ("evidence_hash", repr(suffix))

        env_ts = copy.deepcopy(base_env)
        env_ts["findings"][0]["timestamps"]["ingested_at"] += suffix
        assert validate_envelope(env_ts) != [], ("ingested_at", repr(suffix))

        env_scan_ts = copy.deepcopy(base_env)
        env_scan_ts["findings"][0]["timestamps"]["scan_time"] = (
            "2026-12-28T10:00:00Z" + suffix
        )
        assert validate_envelope(env_scan_ts) != [], ("scan_time", repr(suffix))

        env_top_ext = copy.deepcopy(base_env)
        env_top_ext[f"ext_tool_flag{suffix}"] = True
        assert validate_envelope(env_top_ext) != [], ("top ext", repr(suffix))

        env_f_ext = copy.deepcopy(base_env)
        env_f_ext["findings"][0][f"ext_tool_flag{suffix}"] = True
        assert validate_envelope(env_f_ext) != [], ("finding ext", repr(suffix))

        with pytest.raises(ValueError):
            normalize_rfc3339_utc("2026-12-28T10:00:00Z" + suffix)


def test_strict_json_loads_rejects_lone_surrogates_but_allows_pairs(
    tmp_path: Path,
) -> None:
    for bad in ('"\\ud800"', '"\\udfff"', '{"\\ud83d": 1}', "[\ud800]"):
        with pytest.raises(ValueError, match="surrogate"):
            strict_json_loads(bad)

    # Valid surrogate pair decodes cleanly to U+1F600 (emoji).
    assert strict_json_loads('"\\ud83d\\ude00"') == "\U0001f600"

    bad_file = tmp_path / "lone_surrogate.json"
    bad_file.write_text(
        '{"version": "1.0", "results": [{"msg": "\\ud800"}]}', encoding="utf-8"
    )
    assert main(["--in", "semgrep", str(bad_file)]) == EXIT_INPUT_ERROR
    assert main(["validate", str(bad_file)]) == EXIT_INPUT_ERROR


def test_cli_raw_utf8_lf_stdout_subprocess_under_cp1252(tmp_path: Path) -> None:
    semgrep_doc = {
        "version": "1.95.0",
        "results": [
            {
                "check_id": "synthetic.utf8.check",
                "path": "src/app.py",
                "start": {"line": 1, "col": 1},
                "end": {"line": 1, "col": 10},
                "extra": {
                    "message": "Non-ASCII café — résumé 日本語",
                    "severity": "WARNING",
                    "lines": "label = 'café'",
                    "metadata": {"confidence": "HIGH"},
                },
            }
        ],
    }
    in_file = tmp_path / "utf8_semgrep.json"
    in_file.write_text(json.dumps(semgrep_doc, ensure_ascii=False), encoding="utf-8")

    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "cp1252"
    src_dir = str(TESTS_DIR.parent / "src")
    env["PYTHONPATH"] = src_dir + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "findings_normalizer.cli",
            "--in",
            "semgrep",
            str(in_file),
            "--dedupe",
            "--out",
            "-",
        ],
        capture_output=True,
        env=env,
        check=False,
    )
    assert proc.returncode == EXIT_OK, proc.stderr.decode("utf-8", errors="replace")
    assert b"\r\n" not in proc.stdout
    assert proc.stdout.endswith(b"\n")
    assert b"dedupe: input=1 removed=0 kept=1" in proc.stderr

    parsed = json.loads(proc.stdout.decode("utf-8"))
    assert parsed["findings"][0]["message"] == "Non-ASCII café — résumé 日本語"
    assert validate_envelope(parsed) == []


def test_trivy_oci_image_targets_dedupe_unit_and_cli(tmp_path: Path, capsys) -> None:
    oci_targets = [
        "alpine:3.19 (alpine 3.19.1)",
        "localhost:5000/org/app:1.2.3",
        "python:3.11-slim (debian 12.5)",
        "app:latest",
    ]
    trivy_doc = {
        "SchemaVersion": 2,
        "Metadata": {"Version": "0.72.0"},
        "Results": [
            {
                "Target": target,
                "Class": "os-pkgs",
                "Type": "alpine",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": f"CVE-2026-090{idx}",
                        "PkgName": "busybox",
                        "InstalledVersion": "1.36.0",
                        "Severity": "HIGH",
                        "Title": f"Synthetic OCI vuln for {target}",
                        "PkgIdentifier": {
                            "PURL": f"pkg:apk/alpine/busybox@1.36.0-{idx}"
                        },
                    }
                ],
            }
            for idx, target in enumerate(oci_targets)
        ],
    }

    parsed_env = parse_trivy_dict(trivy_doc)
    deduped_env, stats = dedupe_envelope_with_stats(parsed_env)
    assert stats.input_count == 4
    assert stats.removed == 0
    assert {f["location"]["path"] for f in deduped_env["findings"]} == set(oci_targets)
    assert validate_envelope(deduped_env) == []

    # Invalid URI scheme must still be rejected by dedupe.
    bad_env = copy.deepcopy(parsed_env)
    bad_env["findings"][0]["location"]["path"] = "http://evil.example/image:latest"
    with pytest.raises(ValueError):
        dedupe_envelope_with_stats(bad_env)

    # CLI end-to-end with duplicate OCI finding collapses cleanly.
    dup_doc = copy.deepcopy(trivy_doc)
    dup_doc["Results"].append(copy.deepcopy(trivy_doc["Results"][0]))
    in_file = tmp_path / "trivy_oci.json"
    out_file = tmp_path / "trivy_oci_deduped.json"
    in_file.write_text(json.dumps(dup_doc), encoding="utf-8")

    rc = main(
        [
            "--in",
            "trivy",
            str(in_file),
            "--dedupe",
            "--out",
            str(out_file),
        ]
    )
    assert rc == EXIT_OK
    err = capsys.readouterr().err
    assert "dedupe: input=5 removed=1 kept=4" in err
    cli_env = json.loads(out_file.read_text(encoding="utf-8"))
    assert cli_env[EXT_DEDUPE_INPUT_COUNT] == 5
    assert cli_env[EXT_DEDUPE_REMOVED] == 1
    assert {f["location"]["path"] for f in cli_env["findings"]} == set(oci_targets)
    assert main(["validate", str(out_file)]) == EXIT_OK


def test_cli_multi_input_same_scanner_dedupe(tmp_path: Path, capsys) -> None:
    sarif_in = str(FIXTURES / "sarif_basic.sarif.json")
    semgrep_in = str(FIXTURES / "semgrep_basic.json")
    trivy_in = str(FIXTURES / "trivy_basic.json")
    out_file = tmp_path / "merged_deduped.json"

    rc = main(
        [
            "--in",
            "sarif-2.1.0",
            sarif_in,
            "--in",
            "sarif-2.1.0",
            sarif_in,
            "--in",
            "semgrep",
            semgrep_in,
            "--in",
            "trivy",
            trivy_in,
            "--repo-root",
            "/workspace",
            "--dedupe",
            "--out",
            str(out_file),
        ]
    )
    assert rc == EXIT_OK
    err = capsys.readouterr().err
    assert "dedupe: input=17 removed=4 kept=13" in err

    merged = json.loads(out_file.read_text(encoding="utf-8"))
    assert merged["pack"]["name"] == "multi"
    assert merged[EXT_DEDUPE_INPUT_COUNT] == 17
    assert merged[EXT_DEDUPE_REMOVED] == 4
    assert len(merged["findings"]) == 13
    assert main(["validate", str(out_file)]) == EXIT_OK


def test_cli_raw_utf8_stdin_subprocess_under_cp1252() -> None:
    semgrep_doc = {
        "version": "1.95.0",
        "results": [
            {
                "check_id": "synthetic.utf8.stdin",
                "path": "src/app.py",
                "start": {"line": 2, "col": 1},
                "end": {"line": 2, "col": 10},
                "extra": {
                    "message": "Stdin café — résumé 日本語",
                    "severity": "WARNING",
                    "lines": "label = 'résumé'",
                    "metadata": {"confidence": "HIGH"},
                },
            }
        ],
    }
    raw_stdin = json.dumps(semgrep_doc, ensure_ascii=False).encode("utf-8")

    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "cp1252"
    src_dir = str(TESTS_DIR.parent / "src")
    env["PYTHONPATH"] = src_dir + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "findings_normalizer.cli",
            "--in",
            "semgrep",
            "-",
            "--out",
            "-",
        ],
        input=raw_stdin,
        capture_output=True,
        env=env,
        check=False,
    )
    assert proc.returncode == EXIT_OK, proc.stderr.decode("utf-8", errors="replace")
    assert b"\r\n" not in proc.stdout
    parsed = json.loads(proc.stdout.decode("utf-8"))
    assert parsed["findings"][0]["message"] == "Stdin café — résumé 日本語"
    assert validate_envelope(parsed) == []
