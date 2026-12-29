"""Slice 4 tests: baseline diff, trend summaries, safe_io, and hardening guards."""

from __future__ import annotations

import copy
import hashlib
import io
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
from findings_normalizer.safe_io import (
    FileTooLargeError,
    NonRegularFileError,
    SymlinkOrReparsePointError,
    UnsafeInputError,
    read_regular_file_utf8,
    read_stdin_utf8,
)
from findings_normalizer.schema import (
    build_envelope,
    compute_evidence_hash,
    compute_finding_id,
    serialize_envelope,
    validate_envelope,
)
from findings_normalizer.trend import (
    EXT_BASELINE_DIFF,
    TREND_SCHEMA_VERSION,
    BaselineError,
    build_trend_summary,
    diff_envelopes,
    serialize_trend_summary,
    validate_trend_summary,
)

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
FIXTURES = TESTS_DIR / "fixtures"
GOLDEN = TESTS_DIR / "golden"
FROZEN_ENVELOPE_V0_SHA256 = (
    "06b62c70bb63a4c2877073fce19e4976b72968a887fb858f2fc40f6d3d217f1e"
)


def _make_finding(
    *,
    scanner_name: str = "synthetic-sast",
    rule_id: str = "SYN-001",
    rule_version: str | None = "1.0.0",
    path: str = "src/app.py",
    start_line: int | None = 10,
    snippet: str = "risky_call(x)",
    severity: str = "high",
    confidence: str = "medium",
    message: str = "Synthetic issue.",
    scan_time: str | None = "2026-12-28T12:00:00Z",
) -> dict:
    location: dict = {"path": path}
    if start_line is not None:
        location["start_line"] = start_line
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
    timestamps: dict = {"ingested_at": scan_time or "1970-01-01T00:00:00Z"}
    if scan_time is not None:
        timestamps["scan_time"] = scan_time
    return {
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
            "version": "1.0.0",
            "output_dialect": "sarif-2.1.0",
            "dialect_version": "2.1.0",
        },
        "timestamps": timestamps,
        "message": message,
    }


def _write_env(path: Path, findings: list[dict]) -> dict:
    env = build_envelope(
        pack_name="sarif-2.1.0",
        pack_version="0.1.0",
        findings=findings,
    )
    path.write_bytes(serialize_envelope(env).encode("utf-8"))
    return env


def test_frozen_envelope_v0_schema_hash_unchanged() -> None:
    schema_bytes = (
        REPO_ROOT / "schemas" / "findings-envelope-v0.schema.json"
    ).read_bytes()
    lf_bytes = schema_bytes.replace(b"\r\n", b"\n")
    assert hashlib.sha256(lf_bytes).hexdigest() == FROZEN_ENVELOPE_V0_SHA256


def test_golden_trend_pair_and_cli_determinism(tmp_path: Path) -> None:
    run1 = FIXTURES / "baseline_run1.envelope.json"
    run2 = FIXTURES / "baseline_run2.envelope.json"
    golden = GOLDEN / "baseline_diff_pair.trend.json"

    out1 = tmp_path / "trend1.json"
    out2 = tmp_path / "trend2.json"

    assert main(["trend", str(run1), str(run2), "--out", str(out1)]) == EXIT_OK
    assert main(["trend", str(run1), str(run2), "--out", str(out2)]) == EXIT_OK

    bytes1 = out1.read_bytes()
    bytes2 = out2.read_bytes()
    assert bytes1 == bytes2
    assert b"\r\n" not in bytes1
    assert bytes1.endswith(b"\n")
    assert bytes1 == golden.read_bytes()

    parsed = json.loads(bytes1.decode("utf-8"))
    assert parsed["trend_schema_version"] == TREND_SCHEMA_VERSION
    assert validate_trend_summary(parsed) == []
    assert parsed["summary"]["baseline_total_findings"] == 5
    assert parsed["summary"]["baseline_unique_findings"] == 4
    assert parsed["summary"]["baseline_duplicate_count"] == 1
    assert parsed["summary"]["current_total_findings"] == 4
    assert parsed["summary"]["current_unique_findings"] == 4
    assert parsed["summary"]["current_duplicate_count"] == 0
    assert parsed["summary"]["new_count"] == 1
    assert parsed["summary"]["fixed_count"] == 1
    assert parsed["summary"]["persistent_count"] == 3


def test_cli_normalize_with_baseline_and_trend_out(tmp_path: Path, capsys) -> None:
    sarif_in = FIXTURES / "sarif_basic.sarif.json"
    initial_env = tmp_path / "initial.json"
    assert (
        main(
            [
                "--in",
                "sarif-2.1.0",
                str(sarif_in),
                "--repo-root",
                "/workspace",
                "--out",
                str(initial_env),
            ]
        )
        == EXIT_OK
    )

    # Construct a baseline: drop the last finding (so it is "new" in current)
    # and add one synthetic old finding (so it is "fixed" in current).
    base_doc = json.loads(initial_env.read_text(encoding="utf-8"))
    dropped_id = base_doc["findings"][-1]["finding_id"]
    base_findings = list(base_doc["findings"][:-1])
    fixed_finding = _make_finding(
        rule_id="SYN-OLD-FIXED",
        path="src/removed.py",
        start_line=3,
        snippet="old_call()",
        severity="medium",
    )
    base_findings.append(fixed_finding)
    baseline_path = tmp_path / "baseline.json"
    _write_env(baseline_path, base_findings)

    out1 = tmp_path / "out1.json"
    out2 = tmp_path / "out2.json"
    trend1 = tmp_path / "trend1.json"
    trend2 = tmp_path / "trend2.json"

    for out_p, trend_p in ((out1, trend1), (out2, trend2)):
        rc = main(
            [
                "--in",
                "sarif-2.1.0",
                str(sarif_in),
                "--repo-root",
                "/workspace",
                "--dedupe",
                "--baseline",
                str(baseline_path),
                "--out",
                str(out_p),
                "--trend-out",
                str(trend_p),
            ]
        )
        assert rc == EXIT_OK
        err = capsys.readouterr().err
        assert "dedupe:" in err
        assert (
            "baseline: new=1 fixed=1 persistent=3 (baseline_dups=0 current_dups=0)"
            in err
        )

    assert out1.read_bytes() == out2.read_bytes()
    assert trend1.read_bytes() == trend2.read_bytes()
    assert b"\r\n" not in out1.read_bytes()
    assert b"\r\n" not in trend1.read_bytes()

    emitted_env = json.loads(out1.read_text(encoding="utf-8"))
    assert validate_envelope(emitted_env) == []
    assert main(["validate", str(out1)]) == EXIT_OK

    diff_ext = emitted_env[EXT_BASELINE_DIFF]
    assert diff_ext["schema_version"] == "0"
    assert diff_ext["new"] == [dropped_id]
    assert diff_ext["fixed"] == [fixed_finding["finding_id"]]
    assert len(diff_ext["persistent"]) == 3
    assert diff_ext["counts"] == {
        "baseline_duplicates": 0,
        "baseline_total": 4,
        "baseline_unique": 4,
        "current_duplicates": 0,
        "current_total": 4,
        "current_unique": 4,
        "fixed": 1,
        "new": 1,
        "persistent": 3,
    }

    # Re-using the emitted envelope (containing ext_normalizer_baseline_diff) as the
    # next baseline must succeed cleanly with 0 new, 0 fixed, 4 persistent.
    rerun_out = tmp_path / "rerun.json"
    assert (
        main(
            [
                "--in",
                "sarif-2.1.0",
                str(sarif_in),
                "--repo-root",
                "/workspace",
                "--baseline",
                str(out1),
                "--out",
                str(rerun_out),
            ]
        )
        == EXIT_OK
    )
    rerun_env = json.loads(rerun_out.read_text(encoding="utf-8"))
    assert rerun_env[EXT_BASELINE_DIFF]["new"] == []
    assert rerun_env[EXT_BASELINE_DIFF]["fixed"] == []
    assert len(rerun_env[EXT_BASELINE_DIFF]["persistent"]) == 4


def test_cli_baseline_flag_ordering_and_stdin(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    sarif_in = FIXTURES / "sarif_basic.sarif.json"
    base_path = tmp_path / "base.json"
    _write_env(base_path, [])

    out_before = tmp_path / "before.json"
    out_after = tmp_path / "after.json"
    assert (
        main(
            [
                "--baseline",
                str(base_path),
                "--in",
                "sarif-2.1.0",
                str(sarif_in),
                "--repo-root",
                "/workspace",
                "--out",
                str(out_before),
            ]
        )
        == EXIT_OK
    )
    assert (
        main(
            [
                "--in",
                "sarif-2.1.0",
                str(sarif_in),
                "--repo-root",
                "/workspace",
                "--baseline",
                str(base_path),
                "--out",
                str(out_after),
            ]
        )
        == EXIT_OK
    )
    assert out_before.read_bytes() == out_after.read_bytes()

    # --baseline - reads baseline from stdin while --in reads from file.
    monkeypatch.setattr("sys.stdin", io.StringIO(base_path.read_text(encoding="utf-8")))
    out_stdin = tmp_path / "stdin_base.json"
    assert (
        main(
            [
                "--in",
                "sarif-2.1.0",
                str(sarif_in),
                "--repo-root",
                "/workspace",
                "--baseline",
                "-",
                "--out",
                str(out_stdin),
            ]
        )
        == EXIT_OK
    )
    capsys.readouterr()
    assert out_stdin.read_bytes() == out_before.read_bytes()


def test_empty_baseline_empty_current_and_both_empty() -> None:
    f1 = _make_finding(rule_id="SYN-1", path="a.py", start_line=1)
    empty = build_envelope(pack_name="sarif-2.1.0", pack_version="0.1.0", findings=[])
    one = build_envelope(pack_name="sarif-2.1.0", pack_version="0.1.0", findings=[f1])

    d_new = diff_envelopes(empty, one)
    assert d_new.new_ids == (f1["finding_id"],)
    assert d_new.fixed_ids == ()
    assert d_new.persistent_ids == ()

    d_fixed = diff_envelopes(one, empty)
    assert d_fixed.new_ids == ()
    assert d_fixed.fixed_ids == (f1["finding_id"],)
    assert d_fixed.persistent_ids == ()

    d_empty = diff_envelopes(empty, empty)
    assert d_empty.new_ids == ()
    assert d_empty.fixed_ids == ()
    assert d_empty.persistent_ids == ()
    assert d_empty.baseline_total == 0
    assert d_empty.current_total == 0

    t_empty = build_trend_summary([empty, empty])
    assert validate_trend_summary(t_empty) == []
    assert t_empty["findings"] == []
    assert t_empty["runs"][0]["scan_time"] is None


def test_duplicate_finding_id_representative_is_order_independent() -> None:
    f_low = _make_finding(severity="low", confidence="low", message="low-copy")
    f_high = _make_finding(severity="critical", confidence="high", message="win-copy")
    f_mid = _make_finding(severity="high", confidence="medium", message="mid-copy")
    assert f_low["finding_id"] == f_high["finding_id"] == f_mid["finding_id"]

    env_a = build_envelope(
        pack_name="sarif-2.1.0",
        pack_version="0.1.0",
        findings=[f_low, f_mid, f_high],
    )
    env_b = build_envelope(
        pack_name="sarif-2.1.0",
        pack_version="0.1.0",
        findings=[f_high, f_low, f_mid],
    )
    t_a = build_trend_summary([env_a, env_b])
    t_b = build_trend_summary([env_b, env_a])
    assert serialize_trend_summary(t_a) == serialize_trend_summary(t_b)
    assert validate_trend_summary(t_a) == []
    assert t_a["summary"]["baseline_total_findings"] == 3
    assert t_a["summary"]["baseline_unique_findings"] == 1
    assert t_a["summary"]["baseline_duplicate_count"] == 2
    assert t_a["findings"][0]["severity"] == "critical"
    assert t_a["findings"][0]["confidence"] == "high"
    assert t_a["findings"][0]["history"][0]["count"] == 3


def test_single_run_and_multi_run_trend_lifecycle() -> None:
    f_a = _make_finding(rule_id="A", path="a.py", scan_time="2026-12-01T00:00:00Z")
    f_b = _make_finding(rule_id="B", path="b.py", scan_time="2026-12-01T00:00:00Z")
    f_c = _make_finding(rule_id="C", path="c.py", scan_time="2026-12-02T00:00:00Z")
    f_d = _make_finding(rule_id="D", path="d.py", scan_time="2026-12-01T00:00:00Z")

    run0 = build_envelope(
        pack_name="sarif-2.1.0",
        pack_version="0.1.0",
        findings=[f_a, f_b, f_d],
    )
    run1 = build_envelope(
        pack_name="sarif-2.1.0",
        pack_version="0.1.0",
        findings=[f_b, f_c],
    )
    run2 = build_envelope(
        pack_name="sarif-2.1.0",
        pack_version="0.1.0",
        findings=[f_a, f_c],
    )

    single = build_trend_summary([run0])
    assert validate_trend_summary(single) == []
    assert single["summary"]["run_count"] == 1
    assert single["summary"]["baseline_total_findings"] == 0
    assert single["summary"]["new_count"] == 3
    assert all(
        e["status"] == "new" and e["lifecycle"] == "active" for e in single["findings"]
    )

    multi = build_trend_summary([run0, run1, run2])
    assert validate_trend_summary(multi) == []
    assert multi["summary"]["run_count"] == 3
    assert multi["diff"]["new"] == [f_a["finding_id"]]
    assert multi["diff"]["fixed"] == [f_b["finding_id"]]
    assert multi["diff"]["persistent"] == [f_c["finding_id"]]

    by_id = {entry["finding_id"]: entry for entry in multi["findings"]}
    # Reintroduced finding A: seen in run 0 and run 2.
    assert by_id[f_a["finding_id"]]["status"] == "new"
    assert by_id[f_a["finding_id"]]["lifecycle"] == "active"
    assert by_id[f_a["finding_id"]]["first_seen_run_index"] == 0
    assert by_id[f_a["finding_id"]]["last_seen_run_index"] == 2
    assert by_id[f_a["finding_id"]]["runs_seen"] == 2
    # Previously resolved finding D: seen only in run 0, absent in run 1 & 2.
    assert by_id[f_d["finding_id"]]["status"] == "fixed"
    assert by_id[f_d["finding_id"]]["lifecycle"] == "resolved"
    assert by_id[f_d["finding_id"]]["last_seen_run_index"] == 0
    assert by_id[f_d["finding_id"]]["runs_seen"] == 1

    with pytest.raises(BaselineError):
        build_trend_summary([])


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        ("malformed_json", "{not valid json"),
        ("nan_constant", '{"envelope_version": "0", "x": NaN}'),
        ("infinity_constant", '{"envelope_version": "0", "x": Infinity}'),
        ("neg_infinity_constant", '{"envelope_version": "0", "x": -Infinity}'),
        ("float_overflow", '{"envelope_version": "0", "x": 1e500}'),
        ("duplicate_key", '{"envelope_version": "0", "envelope_version": "0"}'),
        ("lone_surrogate", '{"envelope_version": "0", "ext_t_a": "\\ud800"}'),
        ("deep_nesting", "[" * 200 + "]" * 200),
        ("oversized_int_4300", '{"x": ' + ("9" * 4500) + "}"),
        ("non_object_root", "[]"),
        (
            "wrong_envelope_version",
            json.dumps(
                {
                    "envelope_version": "1",
                    "engine": {"name": "e", "version": "1"},
                    "pack": {"name": "p", "version": "1"},
                    "findings": [],
                }
            ),
        ),
        (
            "missing_findings",
            json.dumps(
                {
                    "envelope_version": "0",
                    "engine": {"name": "e", "version": "1"},
                    "pack": {"name": "p", "version": "1"},
                }
            ),
        ),
        (
            "unknown_top_level_key",
            json.dumps(
                {
                    "envelope_version": "0",
                    "engine": {"name": "e", "version": "1"},
                    "pack": {"name": "p", "version": "1"},
                    "findings": [],
                    "unexpected": True,
                }
            ),
        ),
    ],
)
def test_malformed_and_invalid_baseline_returns_exit_3(
    tmp_path: Path, label: str, payload: str
) -> None:
    bad_base = tmp_path / f"{label}.json"
    bad_base.write_text(payload, encoding="utf-8")
    sarif_in = str(FIXTURES / "sarif_basic.sarif.json")

    assert (
        main(
            [
                "--in",
                "sarif-2.1.0",
                sarif_in,
                "--repo-root",
                "/workspace",
                "--baseline",
                str(bad_base),
            ]
        )
        == EXIT_INPUT_ERROR
    ), label
    assert main(["trend", str(bad_base)]) == EXIT_INPUT_ERROR, label


def test_baseline_rejects_control_chars_and_invalid_utf8(tmp_path: Path) -> None:
    f_ctrl = _make_finding(rule_id="SYN\nBAD")
    ctrl_path = tmp_path / "ctrl_rule.json"
    _write_env(ctrl_path, [f_ctrl])
    assert main(["trend", str(ctrl_path)]) == EXIT_INPUT_ERROR

    f_path_ctrl = _make_finding(path="src/app.py\x07")
    path_ctrl = tmp_path / "ctrl_path.json"
    _write_env(path_ctrl, [f_path_ctrl])
    assert main(["trend", str(path_ctrl)]) == EXIT_INPUT_ERROR

    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe\x00invalid")
    assert main(["trend", str(bad_utf8)]) == EXIT_INPUT_ERROR

    # Trailing newline in finding_id rejected by strict schema check.
    env_nl = build_envelope(
        pack_name="sarif-2.1.0", pack_version="0.1.0", findings=[_make_finding()]
    )
    env_nl["findings"][0]["finding_id"] += "\n"
    nl_path = tmp_path / "nl_fid.json"
    nl_path.write_text(json.dumps(env_nl), encoding="utf-8")
    assert main(["trend", str(nl_path)]) == EXIT_INPUT_ERROR


def test_safe_io_rejects_oversized_directory_control_chars_and_links(
    tmp_path: Path, monkeypatch
) -> None:
    normal = tmp_path / "ok.json"
    normal.write_text("0123456789abcdef", encoding="utf-8")

    with pytest.raises(FileTooLargeError):
        read_regular_file_utf8(str(normal), max_bytes=8)

    monkeypatch.setattr("sys.stdin", io.StringIO("0123456789abcdef"))
    with pytest.raises(FileTooLargeError):
        read_stdin_utf8(max_bytes=8)

    with pytest.raises(NonRegularFileError):
        read_regular_file_utf8(str(tmp_path))
    assert main(["trend", str(tmp_path)]) == EXIT_INPUT_ERROR

    with pytest.raises(UnsafeInputError, match="control character"):
        read_regular_file_utf8(str(normal) + "\n")
    with pytest.raises(UnsafeInputError, match="control character"):
        read_regular_file_utf8(str(normal) + "\x00")
    assert main(["trend", str(normal) + "\x00"]) == EXIT_INPUT_ERROR

    # Windows NTFS junction check (runs on Windows CI / dev hosts).
    if os.name == "nt":
        target_dir = tmp_path / "real_dir"
        target_dir.mkdir()
        inner = target_dir / "base.json"
        _write_env(inner, [])
        junction = tmp_path / "junction_dir"
        res = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(target_dir)],
            capture_output=True,
            check=False,
        )
        if res.returncode == 0:
            try:
                with pytest.raises(SymlinkOrReparsePointError):
                    read_regular_file_utf8(str(junction / "base.json"))
                with pytest.raises(SymlinkOrReparsePointError):
                    read_regular_file_utf8(
                        str(junction / ".." / "real_dir" / "base.json")
                    )
                assert main(["trend", str(junction / "base.json")]) == EXIT_INPUT_ERROR
            finally:
                subprocess.run(
                    ["cmd", "/c", "rmdir", str(junction)],
                    capture_output=True,
                    check=False,
                )

    # Symlink file and symlink ancestor check (where OS permits symlink creation).
    link_file = tmp_path / "link.json"
    real_dir = tmp_path / "sym_target_dir"
    real_dir.mkdir()
    real_file = real_dir / "inside.json"
    _write_env(real_file, [])
    link_dir = tmp_path / "sym_link_dir"
    try:
        link_file.symlink_to(real_file)
        link_dir.symlink_to(real_dir, target_is_directory=True)
    except OSError:
        pytest.skip("Symlink creation not permitted in this environment")

    with pytest.raises(SymlinkOrReparsePointError):
        read_regular_file_utf8(str(link_file))
    with pytest.raises(SymlinkOrReparsePointError):
        read_regular_file_utf8(str(link_dir / "inside.json"))
    with pytest.raises(SymlinkOrReparsePointError):
        read_regular_file_utf8(str(link_dir / ".." / "sym_target_dir" / "inside.json"))
    assert main(["trend", str(link_file)]) == EXIT_INPUT_ERROR


def test_cli_baseline_and_trend_usage_errors(tmp_path: Path) -> None:
    sarif_in = str(FIXTURES / "sarif_basic.sarif.json")
    base_path = tmp_path / "base.json"
    _write_env(base_path, [])

    # Missing baseline file -> exit 2.
    assert (
        main(
            [
                "--in",
                "sarif-2.1.0",
                sarif_in,
                "--baseline",
                str(tmp_path / "missing.json"),
            ]
        )
        == EXIT_USAGE_ERROR
    )
    # --trend-out without --baseline -> exit 2.
    assert (
        main(
            [
                "--in",
                "sarif-2.1.0",
                sarif_in,
                "--trend-out",
                str(tmp_path / "t.json"),
            ]
        )
        == EXIT_USAGE_ERROR
    )
    # Both --in and --baseline reading stdin -> exit 2.
    assert main(["--in", "sarif-2.1.0", "-", "--baseline", "-"]) == EXIT_USAGE_ERROR
    # Both --out and --trend-out writing stdout -> exit 2.
    assert (
        main(
            [
                "--in",
                "sarif-2.1.0",
                sarif_in,
                "--baseline",
                str(base_path),
                "--trend-out",
                "-",
            ]
        )
        == EXIT_USAGE_ERROR
    )
    # --out and --trend-out pointing to the same file -> exit 2.
    same = tmp_path / "same.json"
    assert (
        main(
            [
                "--in",
                "sarif-2.1.0",
                sarif_in,
                "--baseline",
                str(base_path),
                "--out",
                str(same),
                "--trend-out",
                str(same),
            ]
        )
        == EXIT_USAGE_ERROR
    )
    # trend subcommand usage errors.
    assert main(["trend", str(tmp_path / "missing.json")]) == EXIT_USAGE_ERROR
    assert main(["trend", "-", "-"]) == EXIT_USAGE_ERROR
    with pytest.raises(SystemExit) as exc_info:
        main(["trend"])
    assert exc_info.value.code == EXIT_USAGE_ERROR


def test_validate_trend_summary_strict_anchors_and_ascii_digits() -> None:
    run1 = json.loads((FIXTURES / "baseline_run1.envelope.json").read_text("utf-8"))
    run2 = json.loads((FIXTURES / "baseline_run2.envelope.json").read_text("utf-8"))
    base = build_trend_summary([run1, run2])
    assert validate_trend_summary(base) == []

    bad_nl = copy.deepcopy(base)
    bad_nl["diff"]["new"][0] += "\n"
    assert validate_trend_summary(bad_nl) != []

    bad_upper = copy.deepcopy(base)
    bad_upper["findings"][0]["finding_id"] = "A" * 64
    assert validate_trend_summary(bad_upper) != []

    bad_ts = copy.deepcopy(base)
    bad_ts["runs"][0]["scan_time"] = "٢026-12-20T10:00:00Z"
    assert validate_trend_summary(bad_ts) != []

    bad_ts_nl = copy.deepcopy(base)
    bad_ts_nl["runs"][0]["scan_time"] = "2026-12-20T10:00:00Z\n"
    assert validate_trend_summary(bad_ts_nl) != []

    bad_extra = copy.deepcopy(base)
    bad_extra["extra"] = 1
    assert validate_trend_summary(bad_extra) != []


def test_max_scan_time_compares_fractional_seconds_semantically() -> None:
    f_whole = _make_finding(
        rule_id="TS-1", path="a.py", scan_time="2026-12-20T10:00:00Z"
    )
    f_frac = _make_finding(
        rule_id="TS-2", path="b.py", scan_time="2026-12-20T10:00:00.5Z"
    )
    run = build_envelope(
        pack_name="sarif-2.1.0",
        pack_version="0.1.0",
        findings=[f_whole, f_frac],
    )
    trend = build_trend_summary([run])
    assert trend["runs"][0]["scan_time"] == "2026-12-20T10:00:00.5Z"


def test_trend_cli_utf8_lf_stdout_subprocess_under_cp1252(tmp_path: Path) -> None:
    f_utf8 = _make_finding(
        rule_id="SYN-UTF8",
        path="src/café.py",
        message="Non-ASCII café — résumé 日本語",
    )
    run_file = tmp_path / "utf8_run.json"
    _write_env(run_file, [f_utf8])

    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "cp1252"
    src_dir = str(REPO_ROOT / "src")
    env["PYTHONPATH"] = src_dir + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )

    proc = subprocess.run(
        [sys.executable, "-m", "findings_normalizer.cli", "trend", str(run_file)],
        capture_output=True,
        env=env,
        check=False,
    )
    assert proc.returncode == EXIT_OK, proc.stderr.decode("utf-8", errors="replace")
    assert b"\r\n" not in proc.stdout
    assert proc.stdout.endswith(b"\n")
    parsed = json.loads(proc.stdout.decode("utf-8"))
    assert parsed["findings"][0]["location_path"] == "src/café.py"
    assert validate_trend_summary(parsed) == []


def test_normalize_rfc3339_utc_overflow_raises_value_error_and_cli_clean(
    tmp_path: Path,
) -> None:
    from findings_normalizer.schema import normalize_rfc3339_utc

    extreme_timestamps = (
        "0001-01-01T00:00:00+05:30",
        "9999-12-31T23:59:59-08:00",
    )
    sarif_in = str(FIXTURES / "sarif_basic.sarif.json")
    for ts in extreme_timestamps:
        with pytest.raises(ValueError, match="out of UTC range"):
            normalize_rfc3339_utc(ts)

        assert (
            main(
                [
                    "--in",
                    "sarif-2.1.0",
                    sarif_in,
                    "--ingested-at",
                    ts,
                ]
            )
            == EXIT_USAGE_ERROR
        )

        env = build_envelope(
            pack_name="sarif-2.1.0",
            pack_version="0.1.0",
            findings=[_make_finding()],
        )
        env["findings"][0]["timestamps"]["ingested_at"] = ts
        bad_env_file = tmp_path / "extreme_ts.json"
        bad_env_file.write_text(json.dumps(env), encoding="utf-8")

        assert main(["validate", str(bad_env_file)]) == EXIT_INPUT_ERROR
        assert main(["trend", str(bad_env_file)]) == EXIT_INPUT_ERROR
        assert (
            main(
                [
                    "--in",
                    "sarif-2.1.0",
                    sarif_in,
                    "--baseline",
                    str(bad_env_file),
                ]
            )
            == EXIT_INPUT_ERROR
        )


def test_output_path_collision_hardlink_casefold_and_atomic_write(
    tmp_path: Path,
) -> None:
    from findings_normalizer.safe_io import write_text_atomic

    sarif_in = str(FIXTURES / "sarif_basic.sarif.json")
    base_path = tmp_path / "base.json"
    _write_env(base_path, [])

    # Hardlink collision -> EXIT_USAGE_ERROR (2), neither file overwritten.
    file_a = tmp_path / "out_a.json"
    file_b = tmp_path / "out_b.json"
    file_a.write_text("sentinel-a\n", encoding="utf-8")
    os.link(file_a, file_b)
    assert (
        main(
            [
                "--in",
                "sarif-2.1.0",
                sarif_in,
                "--baseline",
                str(base_path),
                "--out",
                str(file_a),
                "--trend-out",
                str(file_b),
            ]
        )
        == EXIT_USAGE_ERROR
    )
    assert file_a.read_text(encoding="utf-8") == "sentinel-a\n"
    assert file_b.read_text(encoding="utf-8") == "sentinel-a\n"

    # Case-folding collision on Windows -> EXIT_USAGE_ERROR (2).
    if os.name == "nt":
        assert (
            main(
                [
                    "--in",
                    "sarif-2.1.0",
                    sarif_in,
                    "--baseline",
                    str(base_path),
                    "--out",
                    str(tmp_path / "case_out.json"),
                    "--trend-out",
                    str(tmp_path / "CASE_OUT.JSON"),
                ]
            )
            == EXIT_USAGE_ERROR
        )
        assert not (tmp_path / "case_out.json").exists()

    # Unsafe --trend-out rejects before creating --out.
    untouched_out = tmp_path / "should_not_exist.json"
    assert (
        main(
            [
                "--in",
                "sarif-2.1.0",
                sarif_in,
                "--baseline",
                str(base_path),
                "--out",
                str(untouched_out),
                "--trend-out",
                str(tmp_path / "bad_trend.json") + "/",
            ]
        )
        == EXIT_INPUT_ERROR
    )
    assert not untouched_out.exists()

    # Atomic write overwrites cleanly and leaves no .tmp artifacts behind.
    atomic_target = tmp_path / "atomic_dir" / "result.json"
    write_text_atomic(str(atomic_target), "first\r\n")
    assert atomic_target.read_bytes() == b"first\n"
    write_text_atomic(str(atomic_target), "second\n")
    assert atomic_target.read_bytes() == b"second\n"
    assert [p.name for p in atomic_target.parent.iterdir()] == ["result.json"]

    # Output through Windows junction rejected and target untouched.
    if os.name == "nt":
        real_dir = tmp_path / "out_real_dir"
        real_dir.mkdir()
        real_file = real_dir / "keep.json"
        real_file.write_text("do-not-overwrite\n", encoding="utf-8")
        junction = tmp_path / "out_junction"
        res = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(real_dir)],
            capture_output=True,
            check=False,
        )
        if res.returncode == 0:
            try:
                assert (
                    main(
                        [
                            "--in",
                            "sarif-2.1.0",
                            sarif_in,
                            "--out",
                            str(junction / "keep.json"),
                        ]
                    )
                    == EXIT_INPUT_ERROR
                )
                assert real_file.read_text(encoding="utf-8") == "do-not-overwrite\n"
            finally:
                subprocess.run(
                    ["cmd", "/c", "rmdir", str(junction)],
                    capture_output=True,
                    check=False,
                )

    # Output through POSIX symlink rejected where symlinks are allowed.
    sym_target = tmp_path / "sym_out_real.json"
    sym_target.write_text("keep-sym\n", encoding="utf-8")
    sym_out = tmp_path / "sym_out_link.json"
    try:
        sym_out.symlink_to(sym_target)
    except OSError:
        return
    assert (
        main(["--in", "sarif-2.1.0", sarif_in, "--out", str(sym_out)])
        == EXIT_INPUT_ERROR
    )
    assert sym_target.read_text(encoding="utf-8") == "keep-sym\n"


def test_safe_io_windows_hazards_and_extended_controls(
    tmp_path: Path, monkeypatch
) -> None:
    from findings_normalizer.safe_io import _validate_path_string

    # Cross-platform device namespaces and trailing separators.
    for bad in (
        "\\\\.\\NUL",
        "\\\\?\\C:\\temp\\a.json",
        "//./NUL",
        "//?/C:/temp/a.json",
        str(tmp_path / "file.json") + "/",
        str(tmp_path / "file.json") + "\\",
    ):
        with pytest.raises(NonRegularFileError):
            _validate_path_string(bad)

    # Windows-specific hazards (exercised on both Windows and Linux CI).
    with monkeypatch.context() as win_mp:
        win_mp.setattr(os, "name", "nt")
        for bad_drive_or_ads in (
            "C:foo.json",
            "D:foo.json",
            "\\foo.json",
            "/foo.json",
            "foo.json:stream",
            "C:\\dir\\foo.json::$DATA",
        ):
            with pytest.raises(UnsafeInputError):
                _validate_path_string(bad_drive_or_ads)

        for bad_dev in (
            "CON",
            "prn.json",
            "AUX.txt",
            "NUL",
            "COM1.envelope.json",
            "LPT9",
            "C:\\dir\\NUL\\a.json",
            "C:\\dir\\CON .json",
        ):
            with pytest.raises(NonRegularFileError):
                _validate_path_string(bad_dev)

    # C1 control characters and Unicode Cf format chars rejected in paths & trend.
    for ch in ("\x85", "\x9b", "\u200b", "\u202e", "\ufeff"):
        with pytest.raises(UnsafeInputError, match="control character"):
            _validate_path_string(f"safe{ch}name.json")

        bad_f = _make_finding(rule_id=f"SYN{ch}001")
        bad_file = tmp_path / "cf_rule.json"
        _write_env(bad_file, [bad_f])
        assert main(["trend", str(bad_file)]) == EXIT_INPUT_ERROR


def test_validate_trend_summary_cross_field_consistency() -> None:
    run1 = json.loads((FIXTURES / "baseline_run1.envelope.json").read_text("utf-8"))
    run2 = json.loads((FIXTURES / "baseline_run2.envelope.json").read_text("utf-8"))
    base = build_trend_summary([run1, run2])
    assert validate_trend_summary(base) == []

    bad_run_count = copy.deepcopy(base)
    bad_run_count["summary"]["run_count"] = 9
    assert validate_trend_summary(bad_run_count) != []

    bad_dup_diff = copy.deepcopy(base)
    bad_dup_diff["diff"]["new"].append(bad_dup_diff["diff"]["new"][0])
    assert validate_trend_summary(bad_dup_diff) != []

    bad_overlap = copy.deepcopy(base)
    bad_overlap["diff"]["fixed"].append(bad_overlap["diff"]["new"][0])
    assert validate_trend_summary(bad_overlap) != []

    bad_count = copy.deepcopy(base)
    bad_count["summary"]["new_count"] = 42
    assert validate_trend_summary(bad_count) != []

    bad_span = copy.deepcopy(base)
    bad_span["findings"][0]["first_seen_run_index"] = 2
    bad_span["findings"][0]["last_seen_run_index"] = 1
    assert validate_trend_summary(bad_span) != []

    bad_runs_seen = copy.deepcopy(base)
    bad_runs_seen["findings"][0]["runs_seen"] = 99
    assert validate_trend_summary(bad_runs_seen) != []

    bad_hist_order = copy.deepcopy(base)
    bad_hist_order["findings"][0]["history"][1]["run_index"] = 0
    assert validate_trend_summary(bad_hist_order) != []


def test_read_stdin_stringio_bounded_read(monkeypatch) -> None:
    requested_sizes: list[int] = []

    class _CountingStringIO(io.StringIO):
        def read(self, size: int | None = -1) -> str:
            requested_sizes.append(-1 if size is None else size)
            return super().read(size)

    monkeypatch.setattr("sys.stdin", _CountingStringIO("0123456789abcdef"))
    with pytest.raises(FileTooLargeError):
        read_stdin_utf8(max_bytes=5)
    assert requested_sizes == [6]
