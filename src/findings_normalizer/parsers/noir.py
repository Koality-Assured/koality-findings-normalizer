"""OWASP Noir endpoint JSON (-f json) parser producing findings envelope v0."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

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

NOIR_DIALECT = "noir"
NOIR_SCANNER_NAME = "noir"
_HTTP_METHOD_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_-]{0,31}\Z")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]")
_EXPLICIT_SCHEME_RE = re.compile(r"\A([A-Za-z][A-Za-z0-9+.-]*):")


class NoirParseError(ParseError):
    """Raised when input is not valid OWASP Noir JSON output or contains unsafe paths."""


def _reject_control_chars(value: str, field: str) -> None:
    if _CONTROL_CHAR_RE.search(value):
        raise NoirParseError(f"{field} contains control characters: {value!r}")


def _safe_urlsplit(url: str, *, field: str) -> Any:
    try:
        return urlsplit(url)
    except ValueError as exc:
        raise NoirParseError(f"{field} is malformed: {url!r}") from exc


def _normalize_noir_path(raw: Any, *, repo_root: str | None) -> str:
    if not isinstance(raw, str):
        raise NoirParseError("Noir file path must be a non-empty string")
    _reject_control_chars(raw, "Noir file path")
    if not raw.strip():
        raise NoirParseError("Noir file path must be a non-empty string")
    try:
        return normalize_path(raw, repo_root=repo_root)
    except SarifParseError as exc:
        raise NoirParseError(str(exc)) from exc


def _normalize_method(raw: Any, *, idx: int) -> str:
    field = f"Noir endpoints[{idx}].method"
    if not isinstance(raw, str):
        raise NoirParseError(f"{field} must be a non-empty string")
    _reject_control_chars(raw, field)
    if not raw.strip():
        raise NoirParseError(f"{field} must be a non-empty string")
    method = raw.strip().upper()
    if not _HTTP_METHOD_RE.match(method):
        raise NoirParseError(f"{field} is invalid: {raw!r}")
    return method


def _normalize_endpoint(raw: Any, *, idx: int) -> str:
    field = f"Noir endpoints[{idx}].url"
    if not isinstance(raw, str):
        raise NoirParseError(f"{field} must be a non-empty string")
    _reject_control_chars(raw, field)
    text = raw.strip()
    if not text:
        raise NoirParseError(f"{field} must be a non-empty string")

    scheme_match = _EXPLICIT_SCHEME_RE.match(text)
    if scheme_match is not None:
        scheme = scheme_match.group(1).lower()
        if scheme not in ("http", "https"):
            raise NoirParseError(f"{field} has unsupported URI scheme: {raw!r}")
        if not text.lower().startswith(f"{scheme}://"):
            raise NoirParseError(f"{field} must include '//' after scheme: {raw!r}")
        parsed = _safe_urlsplit(text, field=field)
        return parsed.path or "/"

    if text.startswith("//"):
        parsed = _safe_urlsplit("http:" + text, field=field)
        return parsed.path or "/"

    parsed = _safe_urlsplit(text, field=field)
    return parsed.path or "/"


def _extract_endpoint_location(
    ep: dict[str, Any],
    *,
    method: str,
    endpoint: str,
    repo_root: str | None,
    idx: int,
) -> dict[str, Any]:
    path = "unknown"
    start_line: int | None = None

    details = ep.get("details")
    if details is not None and not isinstance(details, dict):
        raise NoirParseError(f"Noir endpoints[{idx}].details must be an object")
    if isinstance(details, dict):
        code_paths = details.get("code_paths")
        if code_paths is not None and not isinstance(code_paths, list):
            raise NoirParseError(
                f"Noir endpoints[{idx}].details.code_paths must be an array"
            )
        if isinstance(code_paths, list) and code_paths:
            first_cp = code_paths[0]
            if not isinstance(first_cp, dict):
                raise NoirParseError(
                    f"Noir endpoints[{idx}].details.code_paths[0] must be an object"
                )
            raw_path = first_cp.get("path")
            if isinstance(raw_path, str) and raw_path.strip():
                path = _normalize_noir_path(raw_path, repo_root=repo_root)
            start_line = _extract_positive_int(first_cp, "line")

    location: dict[str, Any] = {
        "endpoint": endpoint,
        "method": method,
        "path": path,
    }
    if start_line is not None:
        location["start_line"] = start_line
    return location


def _parse_endpoint(
    ep: dict[str, Any],
    *,
    idx: int,
    repo_root: str | None,
    pack: PackDefinition,
    scanner_version: str,
    dialect_version: str,
    ingested_at: str,
) -> dict[str, Any]:
    method = _normalize_method(ep.get("method"), idx=idx)
    endpoint = _normalize_endpoint(ep.get("url"), idx=idx)
    rule_id = f"{method} {endpoint}"

    location = _extract_endpoint_location(
        ep,
        method=method,
        endpoint=endpoint,
        repo_root=repo_root,
        idx=idx,
    )
    snippet = f"{method} {endpoint}"
    severity, severity_raw = pack.map_severity(ep.get("severity"))
    confidence = pack.map_confidence(None)
    evidence_hash = compute_evidence_hash(
        snippet=snippet,
        rule_id=rule_id,
        location=location,
    )
    finding_id = compute_finding_id(
        scanner_name=NOIR_SCANNER_NAME,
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
            "dialect_version": dialect_version,
            "name": NOIR_SCANNER_NAME,
            "output_dialect": pack.output_dialect,
            "version": scanner_version,
        },
        "severity": severity,
        "timestamps": {"ingested_at": ingested_at},
    }

    description = ep.get("description")
    if isinstance(description, str) and description:
        finding["message"] = description

    if severity_raw is not None:
        finding["severity_raw"] = severity_raw

    return finding


def _parse_passive_result(
    item: dict[str, Any],
    *,
    idx: int,
    repo_root: str | None,
    pack: PackDefinition,
    scanner_version: str,
    dialect_version: str,
    ingested_at: str,
) -> dict[str, Any]:
    raw_rule_id = item.get("id")
    if not isinstance(raw_rule_id, str):
        raise NoirParseError(
            f"Noir passive_results[{idx}].id must be a non-empty string"
        )
    _reject_control_chars(raw_rule_id, f"Noir passive_results[{idx}].id")
    if not raw_rule_id.strip():
        raise NoirParseError(
            f"Noir passive_results[{idx}].id must be a non-empty string"
        )
    rule_id = raw_rule_id.strip()

    raw_file = item.get("file")
    path = (
        _normalize_noir_path(raw_file, repo_root=repo_root)
        if isinstance(raw_file, str) and raw_file.strip()
        else "unknown"
    )
    location: dict[str, Any] = {"path": path}
    start_line = _extract_positive_int(item, "line")
    if start_line is not None:
        location["start_line"] = start_line

    info_raw = item.get("info")
    if info_raw is not None and not isinstance(info_raw, dict):
        raise NoirParseError(f"Noir passive_results[{idx}].info must be an object")
    info = info_raw if isinstance(info_raw, dict) else {}

    severity, severity_raw = pack.map_severity(info.get("severity"))
    confidence = pack.map_confidence(None)

    match_val = item.get("match")
    snippet = match_val if isinstance(match_val, str) and match_val != "" else None
    evidence_hash = compute_evidence_hash(
        snippet=snippet,
        rule_id=rule_id,
        location=location,
    )
    finding_id = compute_finding_id(
        scanner_name=NOIR_SCANNER_NAME,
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
            "dialect_version": dialect_version,
            "name": NOIR_SCANNER_NAME,
            "output_dialect": pack.output_dialect,
            "version": scanner_version,
        },
        "severity": severity,
        "timestamps": {"ingested_at": ingested_at},
    }

    for msg_key in ("name", "description"):
        val = info.get(msg_key)
        if isinstance(val, str) and val:
            finding["message"] = val
            break

    if severity_raw is not None:
        finding["severity_raw"] = severity_raw

    return finding


def parse_noir_dict(
    data: Any,
    *,
    repo_root: str | None = None,
    ingested_at: str | None = None,
    pack: PackDefinition | None = None,
) -> dict[str, Any]:
    """Parse a decoded OWASP Noir JSON document into canonical findings envelope v0."""
    if not isinstance(data, dict):
        raise NoirParseError("Noir document root must be a JSON object")

    has_endpoints = "endpoints" in data
    has_passive = "passive_results" in data
    if not has_endpoints and not has_passive:
        raise NoirParseError(
            "Noir document must contain 'endpoints' or 'passive_results' array"
        )

    endpoints = data.get("endpoints")
    if has_endpoints and not isinstance(endpoints, list):
        raise NoirParseError("Noir document 'endpoints' must be an array")

    passive_results = data.get("passive_results")
    if has_passive and not isinstance(passive_results, list):
        raise NoirParseError("Noir document 'passive_results' must be an array")

    if repo_root is not None:
        try:
            normalize_path("placeholder.txt", repo_root=repo_root)
        except SarifParseError as exc:
            raise NoirParseError(str(exc)) from exc

    effective_ingested_at = (
        normalize_rfc3339_utc(ingested_at)
        if ingested_at is not None
        else EPOCH_SENTINEL
    )

    active_pack = pack if pack is not None else load_pack(NOIR_DIALECT)
    raw_version = data.get("version")
    scanner_version = "unknown"
    if isinstance(raw_version, str):
        _reject_control_chars(raw_version, "Noir version")
        if raw_version.strip():
            scanner_version = raw_version.strip()
    dialect_version = active_pack.default_dialect_version

    findings: list[dict[str, Any]] = []
    for idx, ep in enumerate(endpoints or []):
        if not isinstance(ep, dict):
            raise NoirParseError(f"Noir endpoints[{idx}] must be an object")
        findings.append(
            _parse_endpoint(
                ep,
                idx=idx,
                repo_root=repo_root,
                pack=active_pack,
                scanner_version=scanner_version,
                dialect_version=dialect_version,
                ingested_at=effective_ingested_at,
            )
        )

    for idx, item in enumerate(passive_results or []):
        if not isinstance(item, dict):
            raise NoirParseError(f"Noir passive_results[{idx}] must be an object")
        findings.append(
            _parse_passive_result(
                item,
                idx=idx,
                repo_root=repo_root,
                pack=active_pack,
                scanner_version=scanner_version,
                dialect_version=dialect_version,
                ingested_at=effective_ingested_at,
            )
        )

    return build_envelope(
        pack_name=active_pack.name,
        pack_version=active_pack.version,
        findings=findings,
    )


def parse_noir_text(
    text: str,
    *,
    repo_root: str | None = None,
    ingested_at: str | None = None,
    pack: PackDefinition | None = None,
) -> dict[str, Any]:
    """Decode strict RFC 8259 JSON text and parse it as OWASP Noir JSON into envelope v0."""
    try:
        decoded = strict_json_loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise NoirParseError(f"Invalid JSON input: {exc}") from exc
    return parse_noir_dict(
        decoded,
        repo_root=repo_root,
        ingested_at=ingested_at,
        pack=pack,
    )
