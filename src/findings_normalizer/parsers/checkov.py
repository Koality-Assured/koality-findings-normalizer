"""Checkov JSON (--output json) parser producing findings envelope v0 via versioned pack."""

from __future__ import annotations

import json
from typing import Any

from findings_normalizer import ENVELOPE_VERSION, EPOCH_SENTINEL
from findings_normalizer.packs import PackDefinition, load_pack
from findings_normalizer.parsers.sarif import (
    ParseError,
    SarifParseError,
    normalize_path,
)
from findings_normalizer.schema import (
    build_envelope,
    compute_evidence_hash,
    compute_finding_id,
    normalize_rfc3339_utc,
    strict_json_loads,
)

CHECKOV_DIALECT = "checkov"
CHECKOV_SCANNER_NAME = "checkov"
_EXPECTED_RESULT_KEYS = (
    "failed_checks",
    "passed_checks",
    "skipped_checks",
    "parsing_errors",
)


class CheckovParseError(ParseError):
    """Raised when input is not valid Checkov JSON output or contains unsafe paths."""


def _normalize_checkov_path(raw: Any, repo_root: str | None) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise CheckovParseError("Checkov file_path must be a non-empty string")
    try:
        return normalize_path(raw, repo_root=repo_root)
    except SarifParseError as exc:
        raise CheckovParseError(str(exc)) from exc


def _extract_line_range(chk: dict[str, Any]) -> tuple[int | None, int | None]:
    line_range = chk.get("file_line_range")
    if not isinstance(line_range, list) or not line_range:
        return None, None

    start_raw = line_range[0]
    start_line = (
        start_raw
        if isinstance(start_raw, int)
        and not isinstance(start_raw, bool)
        and start_raw >= 1
        else None
    )
    end_line: int | None = None
    if len(line_range) >= 2:
        end_raw = line_range[1]
        if isinstance(end_raw, int) and not isinstance(end_raw, bool) and end_raw >= 1:
            end_line = end_raw

    if start_line is not None and end_line is not None and end_line < start_line:
        raise CheckovParseError(
            f"Checkov file_line_range end ({end_line}) must be >= start ({start_line})"
        )
    return start_line, end_line


def _extract_code_block_snippet(chk: dict[str, Any]) -> str | None:
    code_block = chk.get("code_block")
    if not isinstance(code_block, list):
        return None
    lines: list[str] = []
    for entry in code_block:
        if isinstance(entry, list) and len(entry) >= 2 and isinstance(entry[1], str):
            lines.append(entry[1].rstrip("\r\n"))
    joined = "\n".join(lines)
    return joined if joined else None


def parse_checkov_dict(
    data: Any,
    *,
    repo_root: str | None = None,
    ingested_at: str | None = None,
    pack: PackDefinition | None = None,
) -> dict[str, Any]:
    """Parse decoded Checkov JSON (single dict or list of check_type dicts) into envelope v0."""
    if isinstance(data, dict):
        reports = [data]
    elif isinstance(data, list):
        reports = data
    else:
        raise CheckovParseError(
            "Checkov document root must be a JSON object or array of objects"
        )

    if repo_root is not None:
        try:
            normalize_path("placeholder.txt", repo_root=repo_root)
        except SarifParseError as exc:
            raise CheckovParseError(str(exc)) from exc

    effective_ingested_at = (
        normalize_rfc3339_utc(ingested_at)
        if ingested_at is not None
        else EPOCH_SENTINEL
    )

    active_pack = pack if pack is not None else load_pack(CHECKOV_DIALECT)
    findings: list[dict[str, Any]] = []

    for rep_idx, report in enumerate(reports):
        if not isinstance(report, dict):
            raise CheckovParseError(f"Checkov report[{rep_idx}] must be an object")

        results = report.get("results")
        if not isinstance(results, dict) or not any(
            k in results for k in _EXPECTED_RESULT_KEYS
        ):
            raise CheckovParseError(
                f"Checkov report[{rep_idx}].results must be an object containing check arrays"
            )

        summary = report.get("summary")
        scanner_version = "unknown"
        if isinstance(summary, dict):
            raw_ver = summary.get("checkov_version")
            if isinstance(raw_ver, str) and raw_ver.strip():
                scanner_version = raw_ver.strip()

        failed_checks = results.get("failed_checks")
        if failed_checks is not None and not isinstance(failed_checks, list):
            raise CheckovParseError(
                f"Checkov report[{rep_idx}].results.failed_checks must be an array"
            )

        for chk_idx, chk in enumerate(failed_checks or []):
            if not isinstance(chk, dict):
                raise CheckovParseError(
                    f"Checkov report[{rep_idx}].results.failed_checks[{chk_idx}] must be an object"
                )

            raw_rule_id = chk.get("check_id")
            if not isinstance(raw_rule_id, str) or not raw_rule_id.strip():
                raise CheckovParseError(
                    f"Checkov failed_checks[{chk_idx}].check_id must be a non-empty string"
                )
            rule_id = raw_rule_id.strip()

            raw_path = next(
                (
                    val
                    for val in (chk.get("repo_file_path"), chk.get("file_path"))
                    if isinstance(val, str) and val.strip()
                ),
                None,
            )
            location: dict[str, Any] = {
                "path": _normalize_checkov_path(raw_path, repo_root=repo_root)
            }
            start_line, end_line = _extract_line_range(chk)
            if start_line is not None:
                location["start_line"] = start_line
            if end_line is not None:
                location["end_line"] = end_line

            snippet = _extract_code_block_snippet(chk)
            severity, severity_raw = active_pack.map_severity(chk.get("severity"))
            confidence = active_pack.map_confidence(None)
            evidence_hash = compute_evidence_hash(
                snippet=snippet,
                rule_id=rule_id,
                location=location,
            )
            finding_id = compute_finding_id(
                scanner_name=CHECKOV_SCANNER_NAME,
                rule_id=rule_id,
                rule_version=None,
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
                "rule_version": None,
                "scanner": {
                    "dialect_version": active_pack.default_dialect_version,
                    "name": CHECKOV_SCANNER_NAME,
                    "output_dialect": active_pack.output_dialect,
                    "version": scanner_version,
                },
                "severity": severity,
                "timestamps": {"ingested_at": effective_ingested_at},
            }

            check_name = chk.get("check_name")
            if isinstance(check_name, str) and check_name:
                finding["message"] = check_name

            if severity_raw is not None:
                finding["severity_raw"] = severity_raw

            findings.append(finding)

    return build_envelope(
        pack_name=active_pack.name,
        pack_version=active_pack.version,
        findings=findings,
    )


def parse_checkov_text(
    text: str,
    *,
    repo_root: str | None = None,
    ingested_at: str | None = None,
    pack: PackDefinition | None = None,
) -> dict[str, Any]:
    """Decode strict RFC 8259 JSON text and parse it as Checkov JSON into envelope v0."""
    try:
        decoded = strict_json_loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise CheckovParseError(f"Invalid JSON input: {exc}") from exc
    return parse_checkov_dict(
        decoded,
        repo_root=repo_root,
        ingested_at=ingested_at,
        pack=pack,
    )
