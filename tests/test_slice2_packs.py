"""Tests for Slice 2 versioned dialect packs: Grype (v16) and OWASP Noir."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from findings_normalizer.cli import EXIT_INPUT_ERROR, EXIT_OK, main
from findings_normalizer.dedupe import (
    EXT_DEDUPE_INPUT_COUNT,
    EXT_DEDUPE_REMOVED,
    dedupe_envelope_with_stats,
)
from findings_normalizer.packs import PackError, load_pack
from findings_normalizer.parsers.grype import GrypeParseError, parse_grype_dict
from findings_normalizer.parsers.noir import NoirParseError, parse_noir_dict
from findings_normalizer.schema import (
    compute_evidence_hash,
    strict_json_loads,
    validate_envelope,
)

TESTS_DIR = Path(__file__).resolve().parent
FIXTURES = TESTS_DIR / "fixtures"
GOLDEN = TESTS_DIR / "golden"


@pytest.mark.parametrize(
    ("dialect", "fixture_name", "golden_name", "extra_args"),
    [
        (
            "grype",
            "grype_basic.json",
            "grype_basic.envelope.json",
            ["--repo-root", "/workspace"],
        ),
        (
            "noir",
            "noir_basic.json",
            "noir_basic.envelope.json",
            ["--repo-root", "/workspace"],
        ),
    ],
)
def test_slice2_cli_determinism_golden_and_schema(
    tmp_path: Path,
    dialect: str,
    fixture_name: str,
    golden_name: str,
    extra_args: list[str],
) -> None:
    inp = FIXTURES / fixture_name
    out1 = tmp_path / "run1.json"
    out2 = tmp_path / "run2.json"

    assert main(["--in", dialect, str(inp), *extra_args, "--out", str(out1)]) == EXIT_OK
    assert main(["--in", dialect, str(inp), *extra_args, "--out", str(out2)]) == EXIT_OK

    bytes1 = out1.read_bytes()
    bytes2 = out2.read_bytes()
    assert bytes1 == bytes2
    assert b"\r\n" not in bytes1
    assert bytes1.endswith(b"\n")
    assert bytes1 == (GOLDEN / golden_name).read_bytes()

    parsed = json.loads(bytes1.decode("utf-8"))
    assert validate_envelope(parsed) == []
    assert parsed["pack"]["name"] == dialect
    assert parsed["pack"]["version"] == load_pack(dialect).version
    assert main(["validate", str(out1)]) == EXIT_OK


def test_slice2_packs_drive_mapping_without_engine_changes() -> None:
    grype_pack = load_pack("grype")
    assert grype_pack.version == "0.1.0"
    assert grype_pack.default_severity == "info"
    assert grype_pack.default_confidence == "medium"
    assert grype_pack.default_dialect_version == "16"

    noir_pack = load_pack("noir")
    assert noir_pack.version == "0.1.0"
    assert noir_pack.default_severity == "info"
    assert noir_pack.default_confidence == "low"
    assert noir_pack.default_dialect_version == "1"

    # Custom pack overrides prove severity/confidence mappings come from pack data.
    custom_grype = replace(
        grype_pack,
        version="2.0.0",
        severity_map={**grype_pack.severity_map, "NEGLIGIBLE": "low"},
        default_confidence="low",
    )
    raw_grype = json.loads((FIXTURES / "grype_basic.json").read_text(encoding="utf-8"))
    env_grype = parse_grype_dict(raw_grype, repo_root="/workspace", pack=custom_grype)
    assert env_grype["pack"] == {"name": "grype", "version": "2.0.0"}
    by_rule_g = {f["rule_id"]: f for f in env_grype["findings"]}
    assert by_rule_g["CVE-2026-0203"]["severity"] == "low"
    assert by_rule_g["CVE-2026-0203"]["severity_raw"] == "Negligible"
    assert by_rule_g["CVE-2026-0203"]["confidence"] == "low"

    custom_noir = replace(
        noir_pack,
        version="3.0.0",
        severity_map={**noir_pack.severity_map, "SEVERE_CUSTOM": "critical"},
        default_confidence="medium",
    )
    raw_noir = json.loads((FIXTURES / "noir_basic.json").read_text(encoding="utf-8"))
    env_noir = parse_noir_dict(raw_noir, repo_root="/workspace", pack=custom_noir)
    assert env_noir["pack"] == {"name": "noir", "version": "3.0.0"}
    by_rule_n = {f["rule_id"]: f for f in env_noir["findings"]}
    assert by_rule_n["synthetic-unmapped-passive"]["severity"] == "critical"
    assert by_rule_n["synthetic-unmapped-passive"]["severity_raw"] == "SEVERE_CUSTOM"
    assert by_rule_n["GET /healthz"]["confidence"] == "medium"


def test_grype_severity_table_purl_missing_fields_and_ignored() -> None:
    pack = load_pack("grype")
    assert pack.map_severity("CRITICAL") == ("critical", "CRITICAL")
    assert pack.map_severity("Critical") == ("critical", "Critical")
    assert pack.map_severity("High") == ("high", "High")
    assert pack.map_severity("Medium") == ("medium", "Medium")
    assert pack.map_severity("Low") == ("low", "Low")
    assert pack.map_severity("Negligible") == ("info", "Negligible")
    assert pack.map_severity("Unknown") == ("info", "Unknown")
    assert pack.map_severity("CUSTOM_TIER") == ("info", "CUSTOM_TIER")
    assert pack.map_severity(None) == ("info", None)

    raw = json.loads((FIXTURES / "grype_basic.json").read_text(encoding="utf-8"))
    env = parse_grype_dict(raw, repo_root="/workspace")
    by_rule = {f["rule_id"]: f for f in env["findings"]}

    # ignoredMatches excluded.
    assert "CVE-2026-9999" not in by_rule

    v1 = by_rule["CVE-2026-0201"]
    assert v1["location"] == {
        "path": "requirements.txt",
        "purl": "pkg:pypi/synthetic-web@1.2.3",
    }
    assert "start_line" not in v1["location"]
    assert "end_line" not in v1["location"]
    assert v1["evidence_hash"] == compute_evidence_hash(
        snippet="synthetic-web@1.2.3",
        rule_id="CVE-2026-0201",
        location=v1["location"],
    )

    v3 = by_rule["CVE-2026-0203"]
    assert v3["location"]["path"] == "alpine:3.19"
    assert v3["severity"] == "info"
    assert v3["severity_raw"] == "Negligible"

    v4 = by_rule["CVE-2026-0204"]
    assert v4["severity"] == "info"
    assert v4["severity_raw"] == "Unknown"
    assert "message" not in v4

    # Missing optional fields (no severity, no description, no name/version, no source, no descriptor).
    minimal_doc = {
        "matches": [
            {
                "vulnerability": {"id": "GHSA-0000-0000-0001"},
                "artifact": {"purl": "pkg:pypi/only-purl@1.0.0"},
            },
            {
                "vulnerability": {"id": "GHSA-0000-0000-0002", "severity": "UNMAPPED"},
                "artifact": {},
            },
        ]
    }
    minimal_env = parse_grype_dict(minimal_doc)
    assert validate_envelope(minimal_env) == []
    min_by_rule = {f["rule_id"]: f for f in minimal_env["findings"]}

    m1 = min_by_rule["GHSA-0000-0000-0001"]
    assert m1["severity"] == "info"
    assert "severity_raw" not in m1
    assert m1["confidence"] == "medium"
    assert m1["scanner"]["version"] == "unknown"
    assert m1["scanner"]["dialect_version"] == "16"
    assert m1["location"] == {
        "path": "unknown",
        "purl": "pkg:pypi/only-purl@1.0.0",
    }
    assert m1["evidence_hash"] == compute_evidence_hash(
        snippet="pkg:pypi/only-purl@1.0.0",
        rule_id="GHSA-0000-0000-0001",
        location=m1["location"],
    )

    m2 = min_by_rule["GHSA-0000-0000-0002"]
    assert m2["severity"] == "info"
    assert m2["severity_raw"] == "UNMAPPED"
    assert "purl" not in m2["location"]
    assert m2["evidence_hash"] == compute_evidence_hash(
        rule_id="GHSA-0000-0000-0002",
        location=m2["location"],
    )

    # Declared schema.version overrides default dialect_version.
    ver_env = parse_grype_dict({"schema": {"version": "16.0.4"}, "matches": []})
    assert ver_env["findings"] == []
    ver_with_match = parse_grype_dict(
        {
            "schema": {"version": "16.0.4"},
            "source": {"target": "registry.local:5000/org/app:1.0"},
            "matches": [{"vulnerability": {"id": "CVE-2026-0300"}, "artifact": {}}],
        }
    )
    assert ver_with_match["findings"][0]["scanner"]["dialect_version"] == "16.0.4"
    assert (
        ver_with_match["findings"][0]["location"]["path"]
        == "registry.local:5000/org/app:1.0"
    )


def test_grype_path_safety_and_validation_errors() -> None:
    for bad_target in (
        "https://example.invalid/image",
        "file:passwd",
        r"\\server\share\pkg",
        "../../etc/passwd",
        "alpine:3.19 (../escape)",
        "foo\x00bar",
        "%66ile:passwd",
    ):
        with pytest.raises(GrypeParseError):
            parse_grype_dict(
                {
                    "source": {"target": bad_target},
                    "matches": [],
                }
            )

    with pytest.raises(GrypeParseError, match="escapes repository root"):
        parse_grype_dict(
            {
                "matches": [
                    {
                        "vulnerability": {"id": "CVE-2026-0001"},
                        "artifact": {"locations": [{"path": "/other/req.txt"}]},
                    }
                ]
            },
            repo_root="/workspace",
        )

    with pytest.raises(GrypeParseError, match="ignoredMatches"):
        parse_grype_dict({"matches": [], "ignoredMatches": {}})

    with pytest.raises(GrypeParseError, match="artifact.locations"):
        parse_grype_dict(
            {
                "matches": [
                    {
                        "vulnerability": {"id": "CVE-2026-0001"},
                        "artifact": {"locations": "not-a-list"},
                    }
                ]
            }
        )


def test_noir_missing_severity_defaults_info_low_and_preserves_raw() -> None:
    pack = load_pack("noir")
    assert pack.map_severity("critical") == ("critical", "critical")
    assert pack.map_severity("high") == ("high", "high")
    assert pack.map_severity("medium") == ("medium", "medium")
    assert pack.map_severity("low") == ("low", "low")
    assert pack.map_severity("info") == ("info", "info")
    assert pack.map_severity("unknown") == ("info", "unknown")
    assert pack.map_severity("CUSTOM_RISK") == ("info", "CUSTOM_RISK")
    assert pack.map_severity(None) == ("info", None)

    raw = json.loads((FIXTURES / "noir_basic.json").read_text(encoding="utf-8"))
    env = parse_noir_dict(raw, repo_root="/workspace")
    by_rule = {f["rule_id"]: f for f in env["findings"]}

    ep_users = by_rule["GET /api/v1/users/{id}"]
    assert ep_users["severity"] == "info"
    assert "severity_raw" not in ep_users
    assert ep_users["confidence"] == "low"
    assert "message" not in ep_users
    assert ep_users["location"] == {
        "endpoint": "/api/v1/users/{id}",
        "method": "GET",
        "path": "src/routes/users.py",
        "start_line": 42,
    }

    ep_orders = by_rule["POST /api/v1/orders"]
    assert ep_orders["severity"] == "info"
    assert "severity_raw" not in ep_orders
    assert ep_orders["confidence"] == "low"
    assert "start_line" not in ep_orders["location"]
    assert ep_orders["location"] == {
        "endpoint": "/api/v1/orders",
        "method": "POST",
        "path": "src/routes/orders.py",
    }

    ep_health = by_rule["GET /healthz"]
    assert ep_health["location"] == {
        "endpoint": "/healthz",
        "method": "GET",
        "path": "unknown",
    }
    assert ep_health["severity"] == "info"
    assert ep_health["confidence"] == "low"

    passive_high = by_rule["synthetic-debug-flag"]
    assert passive_high["severity"] == "high"
    assert passive_high["severity_raw"] == "high"
    assert passive_high["confidence"] == "low"
    assert passive_high["location"] == {"path": "src/settings.py", "start_line": 9}

    passive_unmapped = by_rule["synthetic-unmapped-passive"]
    assert passive_unmapped["severity"] == "info"
    assert passive_unmapped["severity_raw"] == "SEVERE_CUSTOM"
    assert passive_unmapped["confidence"] == "low"
    assert "start_line" not in passive_unmapped["location"]

    # Explicit endpoint unmapped severity preserves severity_raw and keeps confidence low.
    unmapped_ep_env = parse_noir_dict(
        {
            "endpoints": [
                {
                    "url": "/admin/debug",
                    "method": "DELETE",
                    "severity": "ADVISORY_ONLY",
                }
            ]
        }
    )
    f_ep = unmapped_ep_env["findings"][0]
    assert f_ep["severity"] == "info"
    assert f_ep["severity_raw"] == "ADVISORY_ONLY"
    assert f_ep["confidence"] == "low"
    assert f_ep["scanner"]["version"] == "unknown"


def test_noir_validation_and_path_safety_errors() -> None:
    for bad_method in ("", "GET POST", "GET\nX", "123", "G/T"):
        with pytest.raises(NoirParseError, match="method"):
            parse_noir_dict({"endpoints": [{"url": "/a", "method": bad_method}]})

    for bad_url in (
        "",
        "/bad\x00path",
        "/bad\npath",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "gopher://host.invalid/1",
    ):
        with pytest.raises(NoirParseError, match="url"):
            parse_noir_dict({"endpoints": [{"url": bad_url, "method": "GET"}]})

    with pytest.raises(NoirParseError, match="traversal"):
        parse_noir_dict(
            {
                "endpoints": [
                    {
                        "url": "/a",
                        "method": "GET",
                        "details": {"code_paths": [{"path": "../../etc/passwd"}]},
                    }
                ]
            }
        )

    with pytest.raises(NoirParseError, match="traversal"):
        parse_noir_dict(
            {
                "passive_results": [
                    {"id": "p1", "file": "../../etc/passwd"},
                ]
            }
        )

    with pytest.raises(NoirParseError, match="endpoints"):
        parse_noir_dict({})


@pytest.mark.parametrize("dialect", ["grype", "noir"])
def test_slice2_strict_rfc8259_json_hardening_exit_3(
    tmp_path: Path, dialect: str
) -> None:
    payloads = {
        "bad": "{not valid",
        "nan": '{"matches": [], "endpoints": [], "x": NaN}',
        "inf": '{"matches": [], "endpoints": [], "x": Infinity}',
        "neg_inf": '{"matches": [], "endpoints": [], "x": -Infinity}',
        "overflow": '{"matches": [], "endpoints": [], "x": 1e309}',
        "dup_key": '{"matches": [], "matches": [], "endpoints": []}',
        "surrogate": '{"matches": [{"x": "\\ud800"}], "endpoints": []}',
        "deep_150": "[" * 150 + "]" * 150,
        "deep_5000": "[" * 5000 + "]" * 5000,
        "empty": "{}",
    }
    for name, body in payloads.items():
        path = tmp_path / f"{dialect}_{name}.json"
        path.write_text(body, encoding="utf-8")
        assert main(["--in", dialect, str(path)]) == EXIT_INPUT_ERROR, (dialect, name)


def test_strict_json_loads_hardening_unit() -> None:
    with pytest.raises(ValueError, match="Non-finite float"):
        strict_json_loads("1e309")
    with pytest.raises(ValueError, match="Non-finite float"):
        strict_json_loads("-1e500")
    with pytest.raises(ValueError, match="Duplicate JSON key"):
        strict_json_loads('{"a": 1, "a": 2}')
    with pytest.raises(ValueError, match="Duplicate JSON key"):
        strict_json_loads('{"nested": {"k": 1, "k": 2}}')
    with pytest.raises(ValueError, match="nesting depth"):
        strict_json_loads("{" * 129 + "}" * 129)

    # Brackets inside JSON string literals must not trigger depth limit.
    brackets_str = json.dumps({"text": "[" * 200 + 'escaped \\"' + "{" * 200})
    assert "text" in strict_json_loads(brackets_str)


def test_grype_oci_image_dedupe_and_all_six_dialects_merge(
    tmp_path: Path, capsys
) -> None:
    # Grype OCI image target dedupes cleanly without corrupting image ref.
    grype_raw = json.loads((FIXTURES / "grype_basic.json").read_text(encoding="utf-8"))
    grype_dup = copy.deepcopy(grype_raw)
    grype_dup["matches"].append(copy.deepcopy(grype_raw["matches"][2]))  # alpine:3.19
    dup_in = tmp_path / "grype_dup.json"
    dup_in.write_text(json.dumps(grype_dup), encoding="utf-8")
    dup_out = tmp_path / "grype_dup_out.json"
    assert (
        main(
            [
                "--in",
                "grype",
                str(dup_in),
                "--repo-root",
                "/workspace",
                "--dedupe",
                "--out",
                str(dup_out),
            ]
        )
        == EXIT_OK
    )
    err = capsys.readouterr().err
    assert "dedupe: input=5 removed=1 kept=4" in err
    dup_env = json.loads(dup_out.read_text(encoding="utf-8"))
    assert dup_env[EXT_DEDUPE_INPUT_COUNT] == 5
    assert dup_env[EXT_DEDUPE_REMOVED] == 1
    assert main(["validate", str(dup_out)]) == EXIT_OK

    # Invalid URI scheme must still be rejected by dedupe for Grype findings.
    bad_env = copy.deepcopy(dup_env)
    bad_env["findings"][0]["location"]["path"] = "http://evil.invalid/img:latest"
    with pytest.raises(ValueError):
        dedupe_envelope_with_stats(bad_env)

    # All six dialects merged in opposite orders must yield byte-identical output.
    # Copy checkov_single with repo_file_path under /workspace for --repo-root confinement.
    checkov_ws = json.loads(
        (FIXTURES / "checkov_single.json").read_text(encoding="utf-8")
    )
    for chk in checkov_ws["results"]["failed_checks"]:
        rel = chk.get("repo_file_path", chk["file_path"]).lstrip("/")
        chk["repo_file_path"] = f"/workspace/{rel}"
    checkov_ws_path = tmp_path / "checkov_ws.json"
    checkov_ws_path.write_text(json.dumps(checkov_ws), encoding="utf-8")

    inputs_fwd = [
        "--in",
        "sarif-2.1.0",
        str(FIXTURES / "sarif_basic.sarif.json"),
        "--in",
        "semgrep",
        str(FIXTURES / "semgrep_basic.json"),
        "--in",
        "trivy",
        str(FIXTURES / "trivy_basic.json"),
        "--in",
        "checkov",
        str(checkov_ws_path),
        "--in",
        "grype",
        str(FIXTURES / "grype_basic.json"),
        "--in",
        "noir",
        str(FIXTURES / "noir_basic.json"),
    ]
    inputs_rev = [
        "--in",
        "noir",
        str(FIXTURES / "noir_basic.json"),
        "--in",
        "grype",
        str(FIXTURES / "grype_basic.json"),
        "--in",
        "checkov",
        str(checkov_ws_path),
        "--in",
        "trivy",
        str(FIXTURES / "trivy_basic.json"),
        "--in",
        "semgrep",
        str(FIXTURES / "semgrep_basic.json"),
        "--in",
        "sarif-2.1.0",
        str(FIXTURES / "sarif_basic.sarif.json"),
    ]
    out_fwd = tmp_path / "all_fwd.json"
    out_rev = tmp_path / "all_rev.json"
    assert (
        main(
            [
                *inputs_fwd,
                "--repo-root",
                "/workspace",
                "--dedupe",
                "--out",
                str(out_fwd),
            ]
        )
        == EXIT_OK
    )
    assert (
        main(
            [
                *inputs_rev,
                "--repo-root",
                "/workspace",
                "--dedupe",
                "--out",
                str(out_rev),
            ]
        )
        == EXIT_OK
    )
    assert out_fwd.read_bytes() == out_rev.read_bytes()
    merged = json.loads(out_fwd.read_text(encoding="utf-8"))
    assert merged["pack"]["name"] == "multi"
    assert {f["scanner"]["name"] for f in merged["findings"]} == {
        "synthetic-sast",
        "semgrep",
        "trivy",
        "checkov",
        "grype",
        "noir",
    }
    assert main(["validate", str(out_fwd)]) == EXIT_OK


def test_noir_utf8_binary_stdio_under_cp1252() -> None:
    doc = {
        "version": "0.19.0",
        "endpoints": [
            {
                "url": "/api/café",
                "method": "GET",
                "description": "Endpoint café — 日本語",
                "details": {"code_paths": [{"path": "src/café.py", "line": 3}]},
            }
        ],
    }
    raw_stdin = json.dumps(doc, ensure_ascii=False).encode("utf-8")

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
            "noir",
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
    assert proc.stdout.endswith(b"\n")
    parsed = json.loads(proc.stdout.decode("utf-8"))
    assert parsed["findings"][0]["location"]["endpoint"] == "/api/café"
    assert parsed["findings"][0]["message"] == "Endpoint café — 日本語"
    assert validate_envelope(parsed) == []


def test_slice2_pack_error_returns_exit_3(monkeypatch) -> None:
    import findings_normalizer.packs as packs_mod

    def _boom(_name: str) -> Path:
        raise PackError("simulated pack load error")

    monkeypatch.setattr(packs_mod, "_pack_path", _boom)
    assert (
        main(["--in", "grype", str(FIXTURES / "grype_basic.json")]) == EXIT_INPUT_ERROR
    )
    assert main(["--in", "noir", str(FIXTURES / "noir_basic.json")]) == EXIT_INPUT_ERROR


def test_r1_noir_malformed_url_and_url_stripping_regressions(tmp_path: Path) -> None:
    # MAJOR-1: malformed IPv6 URL raises NoirParseError -> CLI exit 3 (not ValueError/exit 1).
    bad_url_file = tmp_path / "noir_bad_url.json"
    bad_url_file.write_text(
        json.dumps({"endpoints": [{"url": "http://[invalid/api", "method": "GET"}]}),
        encoding="utf-8",
    )
    assert main(["--in", "noir", str(bad_url_file)]) == EXIT_INPUT_ERROR
    with pytest.raises(NoirParseError, match="malformed"):
        parse_noir_dict({"endpoints": [{"url": "//[invalid/api", "method": "GET"}]})

    # MAJOR-2: opaque http:foo/bar rejected.
    for opaque in ("http:foo/bar", "https:foo/bar"):
        with pytest.raises(NoirParseError, match="//"):
            parse_noir_dict({"endpoints": [{"url": opaque, "method": "GET"}]})

    # MAJOR-2: userinfo, host, query, and fragment never leak on full, scheme-relative, or relative URLs.
    env = parse_noir_dict(
        {
            "endpoints": [
                {
                    "url": "https://user:secret@host.invalid:8443/api/items?token=abc#frag",
                    "method": "GET",
                    "details": {"code_paths": [{"path": "src/items.py", "line": 10}]},
                },
                {
                    "url": "//user:secret@host.invalid/api/items?token=xyz#other",
                    "method": "GET",
                    "details": {"code_paths": [{"path": "src/items.py", "line": 10}]},
                },
                {
                    "url": "/api/items?a=1#frag1",
                    "method": "GET",
                    "details": {"code_paths": [{"path": "src/items.py", "line": 10}]},
                },
                {
                    "url": "/api/items?a=2#frag2",
                    "method": "GET",
                    "details": {"code_paths": [{"path": "src/items.py", "line": 10}]},
                },
            ]
        }
    )
    assert len(env["findings"]) == 4
    ids = {f["finding_id"] for f in env["findings"]}
    ev_hashes = {f["evidence_hash"] for f in env["findings"]}
    assert len(ids) == 1
    assert len(ev_hashes) == 1
    for finding in env["findings"]:
        assert finding["location"]["endpoint"] == "/api/items"
        assert finding["rule_id"] == "GET /api/items"
        assert "secret" not in json.dumps(finding)
        assert "token" not in json.dumps(finding)
        assert "frag" not in json.dumps(finding)


def test_r1_control_chars_before_strip_and_shared_path_hardening() -> None:
    from findings_normalizer.parsers.sarif import SarifParseError, normalize_path

    # MINOR-3: control chars (including leading/trailing \n, \r, \t, \u2028, \u2029) rejected before strip().
    for ch in ("\n", "\r", "\t", "\x00", "\u2028", "\u2029"):
        with pytest.raises(NoirParseError, match="control"):
            parse_noir_dict({"endpoints": [{"url": "/a", "method": f"{ch}GET"}]})
        with pytest.raises(NoirParseError, match="control"):
            parse_noir_dict({"passive_results": [{"id": f"rule{ch}", "file": "a.py"}]})
        with pytest.raises(NoirParseError, match="control"):
            parse_noir_dict({"version": f"0.19.0{ch}", "endpoints": []})
        with pytest.raises(NoirParseError, match="control"):
            parse_noir_dict({"endpoints": [{"url": f"/a{ch}", "method": "GET"}]})
        with pytest.raises(GrypeParseError, match="control"):
            parse_grype_dict(
                {"matches": [{"vulnerability": {"id": f"CVE-2026-1{ch}"}}]}
            )
        with pytest.raises(GrypeParseError, match="control"):
            parse_grype_dict(
                {
                    "matches": [
                        {
                            "vulnerability": {"id": "CVE-2026-1"},
                            "artifact": {"purl": f"{ch}pkg:pypi/a@1.0"},
                        }
                    ]
                }
            )
        with pytest.raises(GrypeParseError, match="control"):
            parse_grype_dict({"descriptor": {"version": f"0.87.0{ch}"}, "matches": []})
        with pytest.raises(GrypeParseError, match="control"):
            parse_grype_dict({"schema": {"version": f"16{ch}"}, "matches": []})

    # MINOR-4: shared normalize_path rejects ASCII control chars, double-encoded traversal,
    # and percent-encoded URI schemes.
    for bad_path in (
        "src/app\npy",
        "src/app\r.py",
        "src/app\t.py",
        "src/app\u2028.py",
        "src/app%0a.py",
        "%252e%252e/etc/passwd",
        "src/%252e%252e/secret.txt",
        "file%3A///etc/passwd",
        "file%253A///etc/passwd",
    ):
        with pytest.raises(SarifParseError):
            normalize_path(bad_path)

    # MINOR-5: ignoredMatches entries must be objects.
    with pytest.raises(GrypeParseError, match=r"ignoredMatches\[0\]"):
        parse_grype_dict({"matches": [], "ignoredMatches": ["not-an-object"]})
    with pytest.raises(GrypeParseError, match=r"ignoredMatches\[1\]"):
        parse_grype_dict({"matches": [], "ignoredMatches": [{}, 123]})

    # MINOR-6: schema.version rejects non-string or garbage values, accepts dotted numeric.
    for bad_ver in (16, "", "16-beta", "v16", "16..0", "not-a-version"):
        with pytest.raises(GrypeParseError, match="schema.version"):
            parse_grype_dict({"schema": {"version": bad_ver}, "matches": []})
    ok_ver_env = parse_grype_dict(
        {
            "schema": {"version": "16.1.0"},
            "matches": [{"vulnerability": {"id": "CVE-2026-0999"}, "artifact": {}}],
        }
    )
    assert ok_ver_env["findings"][0]["scanner"]["dialect_version"] == "16.1.0"
