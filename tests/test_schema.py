"""Tests for frozen envelope v0 schema rules, ext_* policy, and finding_id invariants."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from findings_normalizer.schema import (
    build_envelope,
    canonical_json,
    compute_evidence_hash,
    compute_finding_id,
    load_envelope_v0_schema,
    normalize_rfc3339_utc,
    serialize_envelope,
    strict_json_loads,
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
    assert loaded_schema["patternProperties"] == {"^ext_[a-z0-9]+_[a-z0-9_]+$": {}}
    assert loaded_schema["additionalProperties"] is False
    finding_def = loaded_schema["$defs"]["finding"]
    assert finding_def["patternProperties"] == {"^ext_[a-z0-9]+_[a-z0-9_]+$": {}}
    assert finding_def["additionalProperties"] is False
    assert loaded_schema["$defs"]["location"]["required"] == ["path"]


def test_valid_envelope_passes() -> None:
    assert validate_envelope(_sample_envelope()) == []


def test_dependency_and_endpoint_locations_without_start_line() -> None:
    dep_env = _sample_envelope()
    dep_loc = {"path": "requirements.txt", "purl": "pkg:pypi/example@1.0.0"}
    dep_ev = compute_evidence_hash(rule_id="CVE-2026-0001", location=dep_loc)
    dep_id = compute_finding_id(
        scanner_name="synthetic-sca",
        rule_id="CVE-2026-0001",
        rule_version=None,
        location=dep_loc,
        evidence_hash=dep_ev,
    )
    dep_env["findings"][0]["location"] = dep_loc
    dep_env["findings"][0]["rule_id"] = "CVE-2026-0001"
    dep_env["findings"][0]["rule_version"] = None
    dep_env["findings"][0]["evidence_hash"] = dep_ev
    dep_env["findings"][0]["finding_id"] = dep_id
    assert validate_envelope(dep_env) == []

    ep_env = _sample_envelope()
    ep_loc = {"path": "src/api.py", "method": "POST", "endpoint": "/v1/orders"}
    ep_ev = compute_evidence_hash(rule_id="EP-001", location=ep_loc)
    ep_id = compute_finding_id(
        scanner_name="synthetic-noir",
        rule_id="EP-001",
        rule_version=None,
        location=ep_loc,
        evidence_hash=ep_ev,
    )
    ep_env["findings"][0]["location"] = ep_loc
    ep_env["findings"][0]["rule_id"] = "EP-001"
    ep_env["findings"][0]["rule_version"] = None
    ep_env["findings"][0]["evidence_hash"] = ep_ev
    ep_env["findings"][0]["finding_id"] = ep_id
    assert validate_envelope(ep_env) == []

    # Invalid start_line values still fail when present.
    bad_line = _sample_envelope()
    bad_line["findings"][0]["location"]["start_line"] = 0
    assert validate_envelope(bad_line) != []

    # end_line < start_line fails explicit range validation.
    bad_range = _sample_envelope()
    bad_range["findings"][0]["location"]["start_line"] = 10
    bad_range["findings"][0]["location"]["end_line"] = 5
    errors = validate_envelope(bad_range)
    assert any("end_line (5) must be >= start_line (10)" in e for e in errors)


def test_ext_fields_allowed_and_tight_regex_enforced() -> None:
    env = _sample_envelope()
    env["ext_sbom_snapshot_id"] = "snap-001"
    env["ext_pii2_mode"] = {"strict": True}
    env["findings"][0]["ext_sbom_component"] = "pkg:pypi/example@1.0.0"
    env["findings"][0]["ext_gate_waived"] = False
    assert validate_envelope(env) == []

    for bad_key in (
        "unexpected_field",
        "ext__bad",
        "ext_tool_",
        "ext_my-tool_id",
        "ext_SBOM_id",
        "ext_tool_BadCase",
    ):
        env_bad_top = _sample_envelope()
        env_bad_top[bad_key] = "nope"
        assert validate_envelope(env_bad_top) != [], bad_key

        env_bad_finding = _sample_envelope()
        env_bad_finding["findings"][0][bad_key] = "nope"
        assert validate_envelope(env_bad_finding) != [], bad_key


def test_empty_rule_version_rejected() -> None:
    env = _sample_envelope()
    env["findings"][0]["rule_version"] = ""
    assert validate_envelope(env) != []


def test_evidence_hash_fallback_excludes_message() -> None:
    loc = {"path": "config/settings.yaml", "start_line": 7}
    ev_a = compute_evidence_hash(rule_id="SYN-003", location=loc)
    ev_b = compute_evidence_hash(snippet="", rule_id="SYN-003", location=loc)
    assert ev_a == ev_b
    with pytest.raises(TypeError):
        compute_evidence_hash(rule_id="SYN-003", location=loc, message="msg")  # type: ignore[call-arg]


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


def test_build_envelope_tie_breakers_order_deterministically() -> None:
    f1 = _sample_envelope()["findings"][0]
    f2 = copy.deepcopy(f1)
    f2["scanner"]["version"] = "3.0.0"
    f2["message"] = "second variant"

    env_ab = build_envelope(
        pack_name="sarif-2.1.0", pack_version="0.1.0", findings=[f1, f2]
    )
    env_ba = build_envelope(
        pack_name="sarif-2.1.0", pack_version="0.1.0", findings=[f2, f1]
    )
    assert serialize_envelope(env_ab) == serialize_envelope(env_ba)


def test_strict_json_rejects_nan_and_infinity() -> None:
    for bad in ("NaN", "Infinity", "-Infinity", '{"x": NaN}'):
        with pytest.raises(ValueError, match="Non-standard JSON constant"):
            strict_json_loads(bad)
    with pytest.raises(ValueError):
        canonical_json({"x": float("nan")})
    with pytest.raises(ValueError):
        serialize_envelope({"x": float("inf")})


def test_timestamp_canonicalization_and_schema_rejection() -> None:
    assert (
        normalize_rfc3339_utc("2026-12-28T10:00:00.120000z")
        == "2026-12-28T10:00:00.12Z"
    )
    assert (
        normalize_rfc3339_utc("2026-12-28T10:00:00.000000Z") == "2026-12-28T10:00:00Z"
    )

    env = _sample_envelope()
    env["findings"][0]["timestamps"]["ingested_at"] = "2026-12-28T10:00:00+02:00"
    assert validate_envelope(env) != []

    env_bad_date = _sample_envelope()
    env_bad_date["findings"][0]["timestamps"]["ingested_at"] = "2026-02-30T10:00:00Z"
    assert validate_envelope(env_bad_date) != []
