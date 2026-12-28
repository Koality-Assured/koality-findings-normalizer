"""Tests for Slice 1 versioned dialect packs: Semgrep, Trivy, and Checkov."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from findings_normalizer.cli import EXIT_INPUT_ERROR, EXIT_OK, main
from findings_normalizer.packs import PackError, load_pack
from findings_normalizer.parsers.checkov import CheckovParseError, parse_checkov_dict
from findings_normalizer.parsers.semgrep import SemgrepParseError, parse_semgrep_dict
from findings_normalizer.parsers.trivy import TrivyParseError, parse_trivy_dict
from findings_normalizer.schema import compute_evidence_hash, validate_envelope

TESTS_DIR = Path(__file__).resolve().parent
FIXTURES = TESTS_DIR / "fixtures"
GOLDEN = TESTS_DIR / "golden"


@pytest.mark.parametrize(
    ("dialect", "fixture_name", "golden_name", "extra_args"),
    [
        (
            "semgrep",
            "semgrep_basic.json",
            "semgrep_basic.envelope.json",
            ["--repo-root", "/workspace"],
        ),
        (
            "trivy",
            "trivy_basic.json",
            "trivy_basic.envelope.json",
            [],
        ),
        (
            "checkov",
            "checkov_single.json",
            "checkov_single.envelope.json",
            [],
        ),
        (
            "checkov",
            "checkov_multi.json",
            "checkov_multi.envelope.json",
            [],
        ),
    ],
)
def test_slice1_cli_determinism_golden_and_schema(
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


def test_packs_load_and_drive_mapping_without_engine_changes() -> None:
    for pack_name in ("semgrep", "trivy", "checkov"):
        pack = load_pack(pack_name)
        assert pack.name == pack_name
        assert pack.version == "0.1.0"
        assert pack.default_severity == "info"
        assert pack.map_severity("UNMAPPED_XYZ") == ("info", "UNMAPPED_XYZ")
        assert pack.map_severity(None) == ("info", None)

    # Custom pack override proves severity translation comes from pack data, not hard-coded engine tables.
    base_semgrep = load_pack("semgrep")
    custom_pack = replace(
        base_semgrep,
        version="9.9.9",
        severity_map={**base_semgrep.severity_map, "CUSTOM_TIER": "critical"},
    )
    raw = json.loads((FIXTURES / "semgrep_basic.json").read_text(encoding="utf-8"))
    env = parse_semgrep_dict(raw, repo_root="/workspace", pack=custom_pack)
    assert env["pack"] == {"name": "semgrep", "version": "9.9.9"}
    by_rule = {f["rule_id"]: f for f in env["findings"]}
    assert by_rule["custom.audit.experimental-check"]["severity"] == "critical"
    assert by_rule["custom.audit.experimental-check"]["severity_raw"] == "CUSTOM_TIER"

    with pytest.raises(PackError):
        load_pack("../evil")
    with pytest.raises(PackError):
        load_pack("does-not-exist")


def test_semgrep_severity_table_and_fields() -> None:
    pack = load_pack("semgrep")
    assert pack.map_severity("CRITICAL") == ("critical", "CRITICAL")
    assert pack.map_severity("HIGH") == ("high", "HIGH")
    assert pack.map_severity("MEDIUM") == ("medium", "MEDIUM")
    assert pack.map_severity("LOW") == ("low", "LOW")
    assert pack.map_severity("ERROR") == ("high", "ERROR")
    assert pack.map_severity("WARNING") == ("medium", "WARNING")
    assert pack.map_severity("INFO") == ("info", "INFO")
    assert pack.map_severity("EXPERIMENT") == ("info", "EXPERIMENT")
    assert pack.map_severity("INVENTORY") == ("info", "INVENTORY")
    assert pack.map_severity("mystery") == ("info", "mystery")

    raw = json.loads((FIXTURES / "semgrep_basic.json").read_text(encoding="utf-8"))
    env = parse_semgrep_dict(raw, repo_root="/workspace")
    by_rule = {f["rule_id"]: f for f in env["findings"]}

    assert by_rule["python.lang.security.audit.unsafe-eval"]["fingerprint"] == {
        "semgrepFingerprint": "a1b2c3d4e5f60001"
    }
    # Semgrep placeholder sentinel "requires login" (case-insensitive) is skipped on both
    # fingerprint and lines so distinct OSS findings do not collide on evidence_hash.
    assert "fingerprint" not in by_rule["python.lang.security.audit.weak-hash"]
    assert by_rule["python.lang.security.audit.weak-hash"]["rule_version"] == "1.2.0"
    assert by_rule["python.lang.security.audit.weak-hash"]["confidence"] == "low"

    sentinel_doc = {
        "version": "1.95.0",
        "results": [
            {
                "check_id": "r1",
                "path": "a.py",
                "start": {"line": 1},
                "extra": {
                    "lines": " Requires Login ",
                    "fingerprint": " REQUIRES LOGIN ",
                },
            },
            {
                "check_id": "r1",
                "path": "a.py",
                "start": {"line": 2},
                "extra": {
                    "lines": "requires login",
                    "fingerprint": "requires login",
                },
            },
        ],
    }
    sentinel_env = parse_semgrep_dict(sentinel_doc)
    f_line1, f_line2 = sorted(
        sentinel_env["findings"], key=lambda f: f["location"]["start_line"]
    )
    assert "fingerprint" not in f_line1
    assert "fingerprint" not in f_line2
    assert f_line1["evidence_hash"] != f_line2["evidence_hash"]
    assert f_line1["evidence_hash"] == compute_evidence_hash(
        rule_id="r1", location=f_line1["location"]
    )

    # Line range invariant enforced.
    bad_range = {
        "version": "1.95.0",
        "results": [
            {
                "check_id": "r1",
                "path": "a.py",
                "start": {"line": 10},
                "end": {"line": 5},
            }
        ],
    }
    with pytest.raises(SemgrepParseError, match="end.line"):
        parse_semgrep_dict(bad_range)

    # Traversal rejected.
    bad_path = {
        "results": [{"check_id": "r1", "path": "../../etc/passwd"}],
    }
    with pytest.raises(SemgrepParseError, match="traversal"):
        parse_semgrep_dict(bad_path)


def test_trivy_vulns_misconfigs_purl_and_image_targets() -> None:
    pack = load_pack("trivy")
    assert pack.map_severity("CRITICAL") == ("critical", "CRITICAL")
    assert pack.map_severity("HIGH") == ("high", "HIGH")
    assert pack.map_severity("MEDIUM") == ("medium", "MEDIUM")
    assert pack.map_severity("LOW") == ("low", "LOW")
    assert pack.map_severity("UNKNOWN") == ("info", "UNKNOWN")
    assert pack.map_severity("BESPOKE") == ("info", "BESPOKE")

    raw = json.loads((FIXTURES / "trivy_basic.json").read_text(encoding="utf-8"))
    env = parse_trivy_dict(raw)
    by_rule = {f["rule_id"]: f for f in env["findings"]}

    v1 = by_rule["CVE-2026-0101"]
    assert v1["location"] == {
        "path": "requirements.txt",
        "purl": "pkg:pypi/example-http@1.2.3",
    }
    assert "start_line" not in v1["location"]
    assert v1["evidence_hash"] == compute_evidence_hash(
        snippet="example-http@1.2.3",
        rule_id="CVE-2026-0101",
        location=v1["location"],
    )

    v2 = by_rule["CVE-2026-0102"]
    assert v2["severity"] == "info"
    assert v2["severity_raw"] == "UNKNOWN"

    mc1 = by_rule["AVD-DS-0002"]
    assert mc1["location"] == {
        "path": "Dockerfile",
        "start_line": 12,
        "end_line": 13,
    }
    assert mc1["evidence_hash"] == compute_evidence_hash(
        snippet="USER root",
        rule_id="AVD-DS-0002",
        location=mc1["location"],
    )

    # Valid OCI image refs (including registry:port/repo:tag and safe OS suffixes) pass.
    for valid_target in (
        "alpine:3.19 (alpine 3.19.1)",
        "localhost:5000/org/app:1.2.3",
        "registry.local:5000/app:1.0",
        "registry.local:5000/app:1.0 (ubuntu 22.04)",
        "docker.io/library/nginx@sha256:" + ("a" * 64),
    ):
        oci_doc = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": valid_target,
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-2026-9999", "Severity": "MEDIUM"}
                    ],
                }
            ],
        }
        oci_env = parse_trivy_dict(oci_doc)
        assert validate_envelope(oci_env) == []
        assert oci_env["findings"][0]["location"]["path"] == valid_target

    # Adversarial URI-scheme, backslash, Windows-drive, and traversal target bypasses MUST fail.
    for bad_target in (
        "https://example.com/file",
        "http://example.com/file",
        "file:passwd",
        r"file:\etc\passwd",
        r"file:\\server\share\a",
        "%66ile:passwd",
        "gopher:127.0.0.1:70",
        "ldap:directory.local/dc=example",
        "jar:http://example.com/a.jar",
        r"a:..\..\etc\passwd",
        r"C:..\..\etc\passwd",
        r"foo:bar\baz",
        "..:tag",
        "a/b/../..:tag",
        "foo:..",
        "foo:a..b",
        "alpine:3.19 (../etc/passwd)",
        "alpine:3.19 (alpine..3)",
        "localhost:5000/org/../app:1.2.3",
        "%61lpine:3.19",
    ):
        with pytest.raises(TrivyParseError):
            parse_trivy_dict(
                {
                    "SchemaVersion": 2,
                    "Results": [{"Target": bad_target, "Vulnerabilities": []}],
                }
            )

    # Non-OCI filesystem target still enforces --repo-root confinement.
    with pytest.raises(TrivyParseError, match="escapes repository root"):
        parse_trivy_dict(
            {
                "SchemaVersion": 2,
                "Results": [{"Target": "/other/app.py", "Vulnerabilities": []}],
            },
            repo_root="/workspace",
        )

    # Float SchemaVersion rejected; absent SchemaVersion reports "unknown".
    with pytest.raises(TrivyParseError, match="SchemaVersion"):
        parse_trivy_dict({"SchemaVersion": 2.0, "Results": []})
    absent_ver_env = parse_trivy_dict(
        {
            "Results": [
                {
                    "Target": "Dockerfile",
                    "Misconfigurations": [
                        {"ID": "   ", "AVDID": "AVD-DS-FALLBACK", "Severity": "LOW"}
                    ],
                }
            ]
        }
    )
    assert absent_ver_env["findings"][0]["scanner"]["dialect_version"] == "unknown"
    assert absent_ver_env["findings"][0]["rule_id"] == "AVD-DS-FALLBACK"

    with pytest.raises(TrivyParseError, match="EndLine"):
        parse_trivy_dict(
            {
                "SchemaVersion": 2,
                "Results": [
                    {
                        "Target": "Dockerfile",
                        "Misconfigurations": [
                            {
                                "ID": "AVD-1",
                                "CauseMetadata": {"StartLine": 10, "EndLine": 4},
                            }
                        ],
                    }
                ],
            }
        )


def test_checkov_single_multi_severity_and_line_bounds() -> None:
    pack = load_pack("checkov")
    assert pack.map_severity("CRITICAL") == ("critical", "CRITICAL")
    assert pack.map_severity("HIGH") == ("high", "HIGH")
    assert pack.map_severity("MEDIUM") == ("medium", "MEDIUM")
    assert pack.map_severity("LOW") == ("low", "LOW")
    assert pack.map_severity("INFO") == ("info", "INFO")
    assert pack.map_severity("NONE") == ("info", "NONE")
    assert pack.map_severity("UNKNOWN") == ("info", "UNKNOWN")
    assert pack.map_severity("CUSTOM_SEV") == ("info", "CUSTOM_SEV")

    # Whitespace-only repo_file_path falls back cleanly to file_path.
    fallback_env = parse_checkov_dict(
        {
            "results": {
                "failed_checks": [
                    {
                        "check_id": "CKV_FB",
                        "repo_file_path": "   ",
                        "file_path": "/infra/fallback.tf",
                    }
                ]
            }
        }
    )
    assert fallback_env["findings"][0]["location"]["path"] == "infra/fallback.tf"

    with pytest.raises(CheckovParseError, match="file_line_range"):
        parse_checkov_dict(
            {
                "results": {
                    "failed_checks": [
                        {
                            "check_id": "CKV_1",
                            "file_path": "/main.tf",
                            "file_line_range": [20, 5],
                        }
                    ]
                }
            }
        )

    with pytest.raises(CheckovParseError, match="traversal"):
        parse_checkov_dict(
            {
                "results": {
                    "failed_checks": [
                        {
                            "check_id": "CKV_1",
                            "file_path": "../../etc/passwd",
                        }
                    ]
                }
            }
        )


@pytest.mark.parametrize("dialect", ["semgrep", "trivy", "checkov"])
def test_slice1_malformed_nan_and_deep_nesting_return_exit_3(
    tmp_path: Path, dialect: str
) -> None:
    bad_json = tmp_path / f"{dialect}_bad.json"
    bad_json.write_text("{not valid", encoding="utf-8")
    assert main(["--in", dialect, str(bad_json)]) == EXIT_INPUT_ERROR

    nan_json = tmp_path / f"{dialect}_nan.json"
    nan_json.write_text('{"results": [], "x": NaN}', encoding="utf-8")
    assert main(["--in", dialect, str(nan_json)]) == EXIT_INPUT_ERROR

    deep_json = tmp_path / f"{dialect}_deep.json"
    deep_json.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    assert main(["--in", dialect, str(deep_json)]) == EXIT_INPUT_ERROR

    empty_obj = tmp_path / f"{dialect}_empty.json"
    empty_obj.write_text("{}", encoding="utf-8")
    assert main(["--in", dialect, str(empty_obj)]) == EXIT_INPUT_ERROR


def test_pack_name_mismatch_and_cli_pack_error_exit_3(
    tmp_path: Path, monkeypatch
) -> None:
    import findings_normalizer.packs as packs_mod

    bad_pack = tmp_path / "semgrep.json"
    bad_pack.write_text(
        json.dumps(
            {
                "name": "wrong-name",
                "version": "0.1.0",
                "output_dialect": "semgrep-json",
                "default_dialect_version": "1",
                "severity_map": {},
                "default_severity": "info",
                "confidence_map": {},
                "default_confidence": "medium",
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(packs_mod, "_pack_path", lambda _name: bad_pack)
    with pytest.raises(PackError, match="mismatch"):
        load_pack("semgrep")

    # CLI catches PackError and exits 3 instead of raising an uncaught traceback.
    assert (
        main(
            [
                "--in",
                "semgrep",
                str(FIXTURES / "semgrep_basic.json"),
                "--repo-root",
                "/workspace",
            ]
        )
        == EXIT_INPUT_ERROR
    )
