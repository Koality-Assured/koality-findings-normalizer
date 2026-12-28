"""Semgrep JSON (--json) parser producing findings envelope v0 via versioned pack."""

from __future__ import annotations

import json
from typing import Any

from findings_normalizer import ENVELOPE_VERSION, EPOCH_SENTINEL
from findings_normalizer.packs import PackDefinition, load_pack
from findings_normalizer.parsers.sarif import (
    ParseError,
    SarifParseError,
    _extract_positive_int,
    normalize_path,
)
from findings_normalizer.schema import (
    build_envelope,
    compute_evidence_hash,
    compute_finding_id,
    normalize_rfc3339_utc,
    strict_json_loads,
)

SEMGREP_DIALECT = "semgrep"
SEMGREP_SCANNER_NAME = "semgrep"


class SemgrepParseError(ParseError):
    """Raised when input is not valid Semgrep JSON output or contains unsafe paths."""


def _normalize_semgrep_path(raw: Any, repo_root: str | None) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise SemgrepParseError("Semgrep result.path must be a non-empty string")
    try:
        return normalize_path(raw, repo_root=repo_root)
    except SarifParseError as exc:
        raise SemgrepParseError(str(exc)) from exc


def _extract_location(
    result: dict[str, Any],
    *,
    repo_root: str | None,
) -> dict[str, Any]:
    path = _normalize_semgrep_path(result.get("path"), repo_root)
    location: dict[str, Any] = {"path": path}

    start = result.get("start")
    start_line: int | None = None
    if isinstance(start, dict):
        start_line = _extract_positive_int(start, "line")
        if start_line is not None:
            location["start_line"] = start_line
        start_col = _extract_positive_int(start, "col")
        if start_col is not None:
            location["start_column"] = start_col

    end = result.get("end")
    if isinstance(end, dict):
        end_line = _extract_positive_int(end, "line")
        if end_line is not None:
            if start_line is not None and end_line < start_line:
                raise SemgrepParseError(
                    f"Semgrep end.line ({end_line}) must be >= start.line ({start_line})"
                )
            location["end_line"] = end_line

    return location


def parse_semgrep_dict(
    data: Any,
    *,
    repo_root: str | None = None,
    ingested_at: str | None = None,
    pack: PackDefinition | None = None,
) -> dict[str, Any]:
    """Parse a decoded Semgrep JSON document into canonical findings envelope v0."""
    if not isinstance(data, dict):
        raise SemgrepParseError("Semgrep document root must be a JSON object")

    results = data.get("results")
    if not isinstance(results, list):
        raise SemgrepParseError("Semgrep document must contain a 'results' array")

    if repo_root is not None:
        # Validate repo_root early even when results list is empty.
        try:
            normalize_path("placeholder.txt", repo_root=repo_root)
        except SarifParseError as exc:
            raise SemgrepParseError(str(exc)) from exc

    effective_ingested_at = (
        normalize_rfc3339_utc(ingested_at)
        if ingested_at is not None
        else EPOCH_SENTINEL
    )

    active_pack = pack if pack is not None else load_pack(SEMGREP_DIALECT)
    raw_version = data.get("version")
    scanner_version = (
        raw_version.strip()
        if isinstance(raw_version, str) and raw_version.strip()
        else "unknown"
    )

    findings: list[dict[str, Any]] = []
    for idx, result in enumerate(results):
        if not isinstance(result, dict):
            raise SemgrepParseError(f"Semgrep results[{idx}] must be an object")

        raw_rule_id = result.get("check_id")
        if not isinstance(raw_rule_id, str) or not raw_rule_id.strip():
            raise SemgrepParseError(
                f"Semgrep results[{idx}].check_id must be a non-empty string"
            )
        rule_id = raw_rule_id.strip()

        extra = result.get("extra")
        if extra is not None and not isinstance(extra, dict):
            raise SemgrepParseError(f"Semgrep results[{idx}].extra must be an object")
        extra_dict = extra if isinstance(extra, dict) else {}

        metadata = extra_dict.get("metadata")
        metadata_dict = metadata if isinstance(metadata, dict) else {}

        raw_rule_ver = metadata_dict.get("version")
        rule_version = (
            raw_rule_ver.strip()
            if isinstance(raw_rule_ver, str) and raw_rule_ver.strip()
            else None
        )

        severity, severity_raw = active_pack.map_severity(extra_dict.get("severity"))
        confidence = active_pack.map_confidence(metadata_dict.get("confidence"))
        location = _extract_location(result, repo_root=repo_root)

        lines = extra_dict.get("lines")
        snippet = (
            lines
            if isinstance(lines, str)
            and lines.strip()
            and lines.strip().lower() != "requires login"
            else None
        )

        evidence_hash = compute_evidence_hash(
            snippet=snippet,
            rule_id=rule_id,
            location=location,
        )
        finding_id = compute_finding_id(
            scanner_name=SEMGREP_SCANNER_NAME,
            rule_id=rule_id,
            rule_version=rule_version,
            location=location,
            evidence_hash=evidence_hash,
        )

        finding: dict[str, Any] = {
            "confidence": confidence,
            "envelope_version": ENVELOPE_VERSION,
            "evidence_hash": evidence_hash,
            "finding_id": finding_id,
            "location": location,
            "rule_id": rule_id,
            "rule_version": rule_version,
            "scanner": {
                "dialect_version": active_pack.default_dialect_version,
                "name": SEMGREP_SCANNER_NAME,
                "output_dialect": active_pack.output_dialect,
                "version": scanner_version,
            },
            "severity": severity,
            "timestamps": {"ingested_at": effective_ingested_at},
        }

        message = extra_dict.get("message")
        if isinstance(message, str) and message:
            finding["message"] = message

        if severity_raw is not None:
            finding["severity_raw"] = severity_raw

        fp_val = extra_dict.get("fingerprint")
        if isinstance(fp_val, str):
            fp_clean = fp_val.strip()
            if fp_clean and fp_clean.lower() != "requires login":
                finding["fingerprint"] = {"semgrepFingerprint": fp_clean}

        findings.append(finding)

    return build_envelope(
        pack_name=active_pack.name,
        pack_version=active_pack.version,
        findings=findings,
    )


def parse_semgrep_text(
    text: str,
    *,
    repo_root: str | None = None,
    ingested_at: str | None = None,
    pack: PackDefinition | None = None,
) -> dict[str, Any]:
    """Decode strict RFC 8259 JSON text and parse it as Semgrep JSON into envelope v0."""
    try:
        decoded = strict_json_loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise SemgrepParseError(f"Invalid JSON input: {exc}") from exc
    return parse_semgrep_dict(
        decoded,
        repo_root=repo_root,
        ingested_at=ingested_at,
        pack=pack,
    )
