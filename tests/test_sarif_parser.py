"""Tests for SARIF 2.1.0 parser and URI/path normalization."""

from __future__ import annotations

from pathlib import Path

import pytest

from findings_normalizer import EPOCH_SENTINEL
from findings_normalizer.parsers.sarif import (
    SarifParseError,
    normalize_path,
    parse_sarif_dict,
    parse_sarif_text,
)
from findings_normalizer.schema import compute_evidence_hash, validate_envelope

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_basic_sarif_round_trip_and_schema_validity() -> None:
    raw = (FIXTURES / "sarif_basic.sarif.json").read_text(encoding="utf-8")
    env = parse_sarif_text(raw, repo_root="/workspace")
    assert validate_envelope(env) == []
    assert env["envelope_version"] == "0"
    assert env["pack"]["name"] == "sarif-2.1.0"
    assert len(env["findings"]) == 4

    by_rule = {f["rule_id"]: f for f in env["findings"]}

    f1 = by_rule["SYN-001"]
    assert f1["severity"] == "critical"
    assert f1["severity_raw"] == "9.3"
    assert f1["confidence"] == "high"
    assert f1["rule_version"] == "2.0.0"
    assert f1["location"] == {
        "path": "src/app.py",
        "start_line": 42,
        "start_column": 5,
        "end_line": 44,
    }
    assert f1["fingerprint"] == {
        "primaryLocationLineHash": "abc123def456:1",
        "syntheticCustomFp": "fp-syn-001",
    }
    assert f1["timestamps"] == {
        "scan_time": "2026-12-28T12:01:30Z",
        "ingested_at": "2026-12-28T12:01:30Z",
    }
    assert f1["evidence_hash"] == compute_evidence_hash(
        snippet="load_untrusted(payload)",
        rule_id="SYN-001",
        location=f1["location"],
    )

    f2 = by_rule["SYN-002"]
    assert f2["severity"] == "medium"
    assert f2["severity_raw"] == "warning"
    assert f2["confidence"] == "low"
    assert f2["rule_version"] is None
    assert f2["location"]["path"] == "src/crypto/legacy.py"
    # F8: provenance.firstDetectionTimeUtc must NOT be reused as scan_time/ingested_at.
    assert f2["timestamps"] == {
        "scan_time": "2026-12-28T12:01:30Z",
        "ingested_at": "2026-12-28T12:01:30Z",
    }
    assert f2["evidence_hash"] == compute_evidence_hash(
        snippet="digest = weak_hash(data)",
        rule_id="SYN-002",
        location=f2["location"],
    )

    f3 = by_rule["SYN-003"]
    assert f3["severity"] == "low"
    assert f3["confidence"] == "medium"
    assert f3["rule_version"] == "1.1"
    assert "fingerprint" not in f3
    # F13: snippet-absent evidence_hash excludes message.
    assert f3["evidence_hash"] == compute_evidence_hash(
        rule_id="SYN-003",
        location=f3["location"],
    )

    f4 = by_rule["SYN-004"]
    assert f4["severity"] == "info"
    assert f4["severity_raw"] == "unknown-custom-level"


def test_multirun_and_primary_location_only() -> None:
    raw = (FIXTURES / "sarif_multirun.sarif.json").read_text(encoding="utf-8")
    env = parse_sarif_text(raw)
    assert validate_envelope(env) == []
    assert len(env["findings"]) == 3

    by_rule = {f["rule_id"]: f for f in env["findings"]}

    alpha = by_rule["ALPHA-10"]
    assert alpha["scanner"]["name"] == "alpha-scan"
    assert alpha["scanner"]["version"] == "0.9.0"
    assert alpha["severity"] == "high"
    assert alpha["severity_raw"] == "7.2"
    assert alpha["location"] == {
        "path": "pkg/primary.py",
        "start_line": 10,
        "end_line": 12,
    }
    assert alpha["timestamps"] == {"ingested_at": EPOCH_SENTINEL}

    ext = by_rule["EXT-99"]
    assert ext["rule_version"] == "3.0.0"
    assert ext["confidence"] == "high"
    assert ext["severity"] == "low"

    beta = by_rule["BETA-01"]
    assert beta["scanner"]["name"] == "beta-scan"
    assert beta["scanner"]["version"] == "unknown"
    assert beta["message"] == "Finding in second run without driver version."
    assert beta["fingerprint"] == {"betaHash": "deadbeef01"}
    assert beta["timestamps"] == {"ingested_at": EPOCH_SENTINEL}


def test_severity_bool_invalid_and_whitespace_level_regression() -> None:
    doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sev-check",
                        "version": "1.0.0",
                        "rules": [
                            {
                                "id": "R-RULE-SCORE",
                                "defaultConfiguration": {"level": "error"},
                                "properties": {"security-severity": "7.5"},
                            },
                            {
                                "id": "R-RULE-LEVEL",
                                "defaultConfiguration": {"level": "error"},
                            },
                            {
                                "id": "R-RULE-NONE",
                            },
                        ],
                    }
                },
                "results": [
                    {
                        # F3/F4: bool must NOT coerce to 1.0 or mask rule score 7.5.
                        "ruleId": "R-RULE-SCORE",
                        "properties": {"security-severity": True},
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": "a.py"}}}
                        ],
                    },
                    {
                        # F4: whitespace level must fall back to rule defaultConfiguration.level.
                        "ruleId": "R-RULE-LEVEL",
                        "level": "   ",
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": "b.py"}}}
                        ],
                    },
                    {
                        # F4: invalid/out-of-range security-severity preserved in severity_raw on info fallback.
                        "ruleId": "R-RULE-NONE",
                        "properties": {"security-severity": "12.5"},
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": "c.py"}}}
                        ],
                    },
                    {
                        # F3: boolean security-severity with no rule score/level preserves raw bool.
                        "ruleId": "R-RULE-NONE",
                        "properties": {"security-severity": False},
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": "d.py"}}}
                        ],
                    },
                ],
            }
        ],
    }
    env = parse_sarif_dict(doc)
    assert validate_envelope(env) == []
    by_path = {f["location"]["path"]: f for f in env["findings"]}

    assert by_path["a.py"]["severity"] == "high"
    assert by_path["a.py"]["severity_raw"] == "7.5"
    assert by_path["b.py"]["severity"] == "high"
    assert by_path["b.py"]["severity_raw"] == "error"
    assert by_path["c.py"]["severity"] == "info"
    assert by_path["c.py"]["severity_raw"] == "12.5"
    assert by_path["d.py"]["severity"] == "info"
    assert by_path["d.py"]["severity_raw"] == "False"


def test_rule_index_skipped_on_explicit_id_mismatch_and_non_string_fp_rejected() -> (
    None
):
    mismatch_doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "idx-check",
                        "rules": [
                            {
                                "id": "DIFFERENT-RULE",
                                "version": "9.9.9",
                                "defaultConfiguration": {"level": "error"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "EXPLICIT-UNKNOWN",
                        "ruleIndex": 0,
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": "x.py"}}}
                        ],
                    }
                ],
            }
        ],
    }
    env = parse_sarif_dict(mismatch_doc)
    finding = env["findings"][0]
    assert finding["rule_id"] == "EXPLICIT-UNKNOWN"
    assert finding["rule_version"] is None
    assert finding["severity"] == "info"

    bad_fp_doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "fp-check"}},
                "results": [
                    {
                        "ruleId": "R1",
                        "partialFingerprints": {"bad": 123},
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": "x.py"}}}
                        ],
                    }
                ],
            }
        ],
    }
    with pytest.raises(SarifParseError, match="partialFingerprints"):
        parse_sarif_dict(bad_fp_doc)


def test_uri_conversion_and_base_ids() -> None:
    raw = (FIXTURES / "sarif_uris.sarif.json").read_text(encoding="utf-8")
    env = parse_sarif_text(raw, repo_root="/workspace")
    assert validate_envelope(env) == []
    by_rule = {f["rule_id"]: f["location"]["path"] for f in env["findings"]}
    assert by_rule == {
        "URI-1": "src/posix.py",
        "URI-2": "src/local.py",
        "URI-3": "src/chained.py",
        "URI-4": "src/clean.py",
        "URI-5": "src/my file.py",
    }


def test_normalize_path_security_regressions() -> None:
    assert (
        normalize_path(
            r"file:///C:/work/repo/src/app.py",
            repo_root=r"C:\work\repo",
        )
        == "src/app.py"
    )
    assert (
        normalize_path(
            r"C:\work\repo\src\nested\mod.py",
            repo_root=r"c:/work/repo/",
        )
        == "src/nested/mod.py"
    )
    assert normalize_path(r"src\sub\..\ok.py") == "src/ok.py"
    assert normalize_path("file:///repo/src/app.py") == "repo/src/app.py"

    # F5: percent-encoded null byte & scheme rejected after unquoting.
    with pytest.raises(SarifParseError, match="null byte"):
        normalize_path("src/app%00.py")
    with pytest.raises(SarifParseError, match="null byte"):
        normalize_path("file:///workspace/src/app%00.py", repo_root="/workspace")
    with pytest.raises(SarifParseError, match="URI scheme"):
        normalize_path("%68ttps://example.com/file.py")

    # F11: UNC/network paths and relative repo_root rejected.
    with pytest.raises(SarifParseError, match="UNC"):
        normalize_path(r"\\server\share\file.py")
    with pytest.raises(SarifParseError, match="UNC/network"):
        normalize_path("%5c%5cserver%5cshare%5cfile.py")
    with pytest.raises(SarifParseError, match="UNC/network"):
        normalize_path("//server/share/file.py")
    with pytest.raises(SarifParseError, match="absolute"):
        normalize_path("src/app.py", repo_root="relative/root")

    # Traversal rejections.
    with pytest.raises(SarifParseError, match="traversal"):
        normalize_path("../../etc/passwd")
    with pytest.raises(SarifParseError, match="traversal"):
        normalize_path("src/../../etc/passwd")
    with pytest.raises(SarifParseError, match="escapes repository root"):
        normalize_path("file:///workspace/../etc/passwd", repo_root="/workspace")
    with pytest.raises(SarifParseError, match="escapes repository root"):
        normalize_path("file:///other/project/a.py", repo_root="/workspace")

    # F5: logicalLocations also reject null bytes and traversal.
    for bad_logical in ("pkg/a%00b", "../../etc/passwd"):
        doc = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "log-check"}},
                    "results": [
                        {
                            "ruleId": "L1",
                            "locations": [
                                {
                                    "logicalLocations": [
                                        {"fullyQualifiedName": bad_logical}
                                    ]
                                }
                            ],
                        }
                    ],
                }
            ],
        }
        with pytest.raises(SarifParseError):
            parse_sarif_dict(doc)

    with pytest.raises(SarifParseError, match="Cyclic uriBaseId"):
        normalize_path(
            "a.py",
            uri_base_id="A",
            original_uri_base_ids={
                "A": {"uri": "x/", "uriBaseId": "B"},
                "B": {"uri": "y/", "uriBaseId": "A"},
            },
        )


def test_malformed_and_strict_json_sarif_inputs_raise() -> None:
    with pytest.raises(SarifParseError):
        parse_sarif_text("{invalid json")
    with pytest.raises(SarifParseError, match="Non-standard JSON constant"):
        parse_sarif_text('{"version": "2.1.0", "runs": [], "extra": NaN}')
    with pytest.raises(SarifParseError):
        parse_sarif_text("[" * 5000 + "]" * 5000)
    with pytest.raises(SarifParseError):
        parse_sarif_dict([])
    with pytest.raises(SarifParseError):
        parse_sarif_dict({"version": "2.0.0", "runs": []})
    with pytest.raises(SarifParseError):
        parse_sarif_dict({"version": "2.1.0", "runs": "not-a-list"})
    with pytest.raises(SarifParseError, match="endLine"):
        parse_sarif_dict(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "range-check"}},
                        "results": [
                            {
                                "ruleId": "R1",
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "a.py"},
                                            "region": {"startLine": 12, "endLine": 8},
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        )
