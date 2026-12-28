"""Tests for frozen envelope v0 schema rules, ext_* policy, and finding_id invariants."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from findings_normalizer.schema import (
    compute_evidence_hash,
    compute_finding_id,
    load_envelope_v0_schema,
    validate_envelope,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _sample_envelope() -> dict:
    location = {"path": "src/app.py", "start_line": 12}
    evidence_hash = compute_evidence_hash(
        snippet="synthetic_call()",
        rule_id="RULE-1",
        location=location,
    )
    finding_id = compute_finding_id(
        scanner_name="synthetic-tool",
        rule_id="RULE-1",
        rule_version="1.0.0",
        location=location,
        evidence_hash=evidence_hash,
    )
    return {
        "envelope_version": "0",
        "engine": {"name": "koality-findings-normalizer", "version": "0.1.0"},
        "pack": {"name": "sarif-2.1.0", "version": "0.1.0"},
        "findings": [
            {
                "envelope_version": "0",
                "finding_id": finding_id,
                "rule_id": "RULE-1",
                "rule_version": "1.0.0",
                "severity": "high",
                "location": location,
                "evidence_hash": evidence_hash,
                "confidence": "high",
                "scanner": {
                    "name": "synthetic-tool",
                    "version": "2.1.0",
                    "output_dialect": "sarif-2.1.0",
                    "dialect_version": "2.1.0",
                },
                "timestamps": {
                    "scan_time": "2026-12-28T10:00:00Z",
                    "ingested_at": "2026-12-28T10:05:00Z",
                },
            }
        ],
    }


def test_canonical_schema_matches_repo_file() -> None:
    repo_schema_path = REPO_ROOT / "schemas" / "findings-envelope-v0.schema.json"
    disk_schema = json.loads(repo_schema_path.read_text(encoding="utf-8"))
    loaded_schema = load_envelope_v0_schema()
    assert loaded_schema == disk_schema
    assert loaded_schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert loaded_schema["patternProperties"] == {"^ext_[a-z0-9]+_": {}}
    assert loaded_schema["additionalProperties"] is False
    finding_def = loaded_schema["$defs"]["finding"]
    assert finding_def["patternProperties"] == {"^ext_[a-z0-9]+_": {}}
    assert finding_def["additionalProperties"] is False


def test_valid_envelope_passes() -> None:
    assert validate_envelope(_sample_envelope()) == []


def test_ext_fields_allowed_on_envelope_and_finding() -> None:
    env = _sample_envelope()
    env["ext_sbom_snapshot_id"] = "snap-001"
    env["ext_pii2_mode"] = {"strict": True}
    env["findings"][0]["ext_sbom_component"] = "pkg:pypi/example@1.0.0"
    env["findings"][0]["ext_gate_waived"] = False
    assert validate_envelope(env) == []


def test_non_ext_extra_fields_rejected_on_envelope_and_finding() -> None:
    env_bad_top = _sample_envelope()
    env_bad_top["unexpected_field"] = "nope"
    assert any("unexpected_field" in err for err in validate_envelope(env_bad_top))

    env_bad_finding = _sample_envelope()
    env_bad_finding["findings"][0]["custom_meta"] = 123
    assert any("custom_meta" in err for err in validate_envelope(env_bad_finding))

    env_bad_prefix_empty_tool = _sample_envelope()
    env_bad_prefix_empty_tool["ext__bad"] = True
    assert validate_envelope(env_bad_prefix_empty_tool) != []

    env_bad_prefix_upper = _sample_envelope()
    env_bad_prefix_upper["findings"][0]["ext_SBOM_id"] = "x"
    assert validate_envelope(env_bad_prefix_upper) != []


def test_finding_id_excludes_timestamps_and_ext_fields() -> None:
    base = _sample_envelope()["findings"][0]
    mutated = copy.deepcopy(base)
    mutated["timestamps"] = {
        "scan_time": "2030-01-01T00:00:00Z",
        "ingested_at": "2031-05-06T07:08:09Z",
    }
    mutated["ext_sbom_snapshot_id"] = "different-snapshot"
    mutated["scanner"]["version"] = "9.9.9"
    mutated["message"] = "changed wording"
    mutated["severity"] = "low"
    mutated["confidence"] = "low"
    mutated["fingerprint"] = {"primaryLocationLineHash": "other"}

    id_base = compute_finding_id(
        scanner_name=base["scanner"]["name"],
        rule_id=base["rule_id"],
        rule_version=base["rule_version"],
        location=base["location"],
        evidence_hash=base["evidence_hash"],
    )
    id_mutated = compute_finding_id(
        scanner_name=mutated["scanner"]["name"],
        rule_id=mutated["rule_id"],
        rule_version=mutated["rule_version"],
        location=mutated["location"],
        evidence_hash=mutated["evidence_hash"],
    )
    assert id_base == id_mutated


def test_finding_id_changes_when_canonical_inputs_change() -> None:
    loc = {"path": "src/app.py", "start_line": 10}
    ev = compute_evidence_hash(snippet="a()", rule_id="R1", location=loc)
    base_id = compute_finding_id(
        scanner_name="s1",
        rule_id="R1",
        rule_version="1.0",
        location=loc,
        evidence_hash=ev,
    )

    assert base_id != compute_finding_id(
        scanner_name="s2",
        rule_id="R1",
        rule_version="1.0",
        location=loc,
        evidence_hash=ev,
    )
    assert base_id != compute_finding_id(
        scanner_name="s1",
        rule_id="R2",
        rule_version="1.0",
        location=loc,
        evidence_hash=ev,
    )
    assert base_id != compute_finding_id(
        scanner_name="s1",
        rule_id="R1",
        rule_version=None,
        location=loc,
        evidence_hash=ev,
    )
    assert base_id != compute_finding_id(
        scanner_name="s1",
        rule_id="R1",
        rule_version="1.0",
        location={"path": "src/app.py", "start_line": 11},
        evidence_hash=ev,
    )
    assert base_id != compute_finding_id(
        scanner_name="s1",
        rule_id="R1",
        rule_version="1.0",
        location=loc,
        evidence_hash=compute_evidence_hash(snippet="b()", rule_id="R1", location=loc),
    )


def test_invalid_timestamps_rejected_by_schema() -> None:
    env = _sample_envelope()
    env["findings"][0]["timestamps"]["ingested_at"] = "2026-12-28T10:00:00+02:00"
    assert validate_envelope(env) != []

    env_bad_date = _sample_envelope()
    env_bad_date["findings"][0]["timestamps"]["ingested_at"] = "2026-02-30T10:00:00Z"
    assert validate_envelope(env_bad_date) != []
