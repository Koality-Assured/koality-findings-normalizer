"""Grype scan-report JSON (-o json, schema v16) parser producing findings envelope v0."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import unquote

from findings_normalizer import ENVELOPE_VERSION, EPOCH_SENTINEL
from findings_normalizer.packs import PackDefinition, load_pack
from findings_normalizer.parsers.sarif import (
    _WINDOWS_DRIVE_RE,
    ParseError,
    SarifParseError,
    normalize_path,
)
from findings_normalizer.parsers.trivy import _is_safe_oci_image_ref
from findings_normalizer.schema import (
    build_envelope,
    compute_evidence_hash,
    compute_finding_id,
    normalize_rfc3339_utc,
    strict_json_loads,
)

GRYPE_DIALECT = "grype"
GRYPE_SCANNER_NAME = "grype"
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]")
_SCHEMA_VERSION_RE = re.compile(r"\A[0-9]+(?:\.[0-9]+)*\Z")


class GrypeParseError(ParseError):
    """Raised when input is not valid Grype JSON output or contains unsafe paths."""


def _reject_control_chars(value: str, field: str) -> None:
    if _CONTROL_CHAR_RE.search(value):
        raise GrypeParseError(f"{field} contains control character: {value!r}")


def _normalize_grype_path(
    raw: Any,
    *,
    repo_root: str | None,
    allow_image_ref: bool = False,
) -> str:
    if not isinstance(raw, str):
        raise GrypeParseError("Grype location path must be a non-empty string")
    _reject_control_chars(raw, "Grype location path")
    text = raw.strip()
    if not text:
        raise GrypeParseError("Grype location path must be a non-empty string")

    decoded = unquote(text) if "%" in text else text
    _reject_control_chars(decoded, "Grype location path")

    if (
        allow_image_ref
        and not text.lower().startswith("file://")
        and not _WINDOWS_DRIVE_RE.match(decoded)
        and ":" in decoded
    ):
        if _is_safe_oci_image_ref(text):
            return text
        raise GrypeParseError(
            f"Unsupported URI scheme or invalid OCI image target: {raw!r}"
        )

    try:
        return normalize_path(raw, repo_root=repo_root)
    except SarifParseError as exc:
        raise GrypeParseError(str(exc)) from exc


def _resolve_source_path(
    data: dict[str, Any],
    *,
    repo_root: str | None,
) -> str | None:
    """Extract and safely normalize optional source.target fallback path."""
    source = data.get("source")
    if not isinstance(source, dict):
        return None
    target = source.get("target")
    if isinstance(target, str) and target.strip():
        return _normalize_grype_path(
            target,
            repo_root=repo_root,
            allow_image_ref=True,
        )
    if isinstance(target, dict):
        user_input = target.get("userInput")
        if isinstance(user_input, str) and user_input.strip():
            return _normalize_grype_path(
                user_input,
                repo_root=repo_root,
                allow_image_ref=True,
            )
    return None


def _extract_dialect_version(data: dict[str, Any], pack: PackDefinition) -> str:
    """Return declared report schema version when valid numeric dotted string, else pack default ('16')."""
    schema_obj = data.get("schema")
    if isinstance(schema_obj, dict) and "version" in schema_obj:
        raw_ver = schema_obj.get("version")
        if not isinstance(raw_ver, str):
            raise GrypeParseError(f"Grype schema.version must be a string: {raw_ver!r}")
        _reject_control_chars(raw_ver, "Grype schema.version")
        ver = raw_ver.strip()
        if not _SCHEMA_VERSION_RE.match(ver):
            raise GrypeParseError(
                f"Grype schema.version must be a dotted numeric version: {raw_ver!r}"
            )
        return ver
    return pack.default_dialect_version


def _extract_artifact_location_path(
    artifact: dict[str, Any],
    *,
    source_fallback: str | None,
    repo_root: str | None,
) -> str:
    locations = artifact.get("locations")
    if locations is not None and not isinstance(locations, list):
        raise GrypeParseError("Grype artifact.locations must be an array")
    if isinstance(locations, list) and locations:
        first_loc = locations[0]
        if not isinstance(first_loc, dict):
            raise GrypeParseError("Grype artifact.locations[0] must be an object")
        raw_path = first_loc.get("path")
        if isinstance(raw_path, str) and raw_path.strip():
            return _normalize_grype_path(raw_path, repo_root=repo_root)
    if source_fallback is not None:
        return source_fallback
    return "unknown"


def _extract_artifact_snippet(
    artifact: dict[str, Any],
    purl: str | None,
) -> str | None:
    name = artifact.get("name")
    version = artifact.get("version")
    if (
        isinstance(name, str)
        and name.strip()
        and isinstance(version, str)
        and version.strip()
    ):
        return f"{name.strip()}@{version.strip()}"
    if purl is not None:
        return purl
    return None


def parse_grype_dict(
    data: Any,
    *,
    repo_root: str | None = None,
    ingested_at: str | None = None,
    pack: PackDefinition | None = None,
) -> dict[str, Any]:
    """Parse a decoded Grype JSON document into canonical findings envelope v0."""
    if not isinstance(data, dict):
        raise GrypeParseError("Grype document root must be a JSON object")

    matches = data.get("matches")
    if not isinstance(matches, list):
        raise GrypeParseError("Grype document must contain a 'matches' array")

    ignored = data.get("ignoredMatches")
    if ignored is not None:
        if not isinstance(ignored, list):
            raise GrypeParseError("Grype document 'ignoredMatches' must be an array")
        for ig_idx, ig_entry in enumerate(ignored):
            if not isinstance(ig_entry, dict):
                raise GrypeParseError(
                    f"Grype ignoredMatches[{ig_idx}] must be an object"
                )

    if repo_root is not None:
        try:
            normalize_path("placeholder.txt", repo_root=repo_root)
        except SarifParseError as exc:
            raise GrypeParseError(str(exc)) from exc

    effective_ingested_at = (
        normalize_rfc3339_utc(ingested_at)
        if ingested_at is not None
        else EPOCH_SENTINEL
    )

    active_pack = pack if pack is not None else load_pack(GRYPE_DIALECT)
    dialect_version = _extract_dialect_version(data, active_pack)

    descriptor = data.get("descriptor")
    scanner_version = "unknown"
    if isinstance(descriptor, dict):
        raw_ver = descriptor.get("version")
        if isinstance(raw_ver, str):
            _reject_control_chars(raw_ver, "Grype descriptor.version")
            if raw_ver.strip():
                scanner_version = raw_ver.strip()

    source_fallback = _resolve_source_path(data, repo_root=repo_root)

    findings: list[dict[str, Any]] = []
    for idx, match in enumerate(matches):
        if not isinstance(match, dict):
            raise GrypeParseError(f"Grype matches[{idx}] must be an object")

        vuln = match.get("vulnerability")
        if not isinstance(vuln, dict):
            raise GrypeParseError(
                f"Grype matches[{idx}].vulnerability must be an object"
            )
        raw_rule_id = vuln.get("id")
        if not isinstance(raw_rule_id, str):
            raise GrypeParseError(
                f"Grype matches[{idx}].vulnerability.id must be a non-empty string"
            )
        _reject_control_chars(raw_rule_id, f"Grype matches[{idx}].vulnerability.id")
        if not raw_rule_id.strip():
            raise GrypeParseError(
                f"Grype matches[{idx}].vulnerability.id must be a non-empty string"
            )
        rule_id = raw_rule_id.strip()

        artifact_raw = match.get("artifact")
        if artifact_raw is not None and not isinstance(artifact_raw, dict):
            raise GrypeParseError(f"Grype matches[{idx}].artifact must be an object")
        artifact = artifact_raw if isinstance(artifact_raw, dict) else {}

        loc_path = _extract_artifact_location_path(
            artifact,
            source_fallback=source_fallback,
            repo_root=repo_root,
        )
        location: dict[str, Any] = {"path": loc_path}

        raw_purl = artifact.get("purl")
        purl: str | None = None
        if isinstance(raw_purl, str):
            _reject_control_chars(raw_purl, f"Grype matches[{idx}].artifact.purl")
            if raw_purl.strip():
                purl = raw_purl.strip()
                location["purl"] = purl

        # Dependency findings are not line-addressed; omit start_line/end_line.
        snippet = _extract_artifact_snippet(artifact, purl)
        severity, severity_raw = active_pack.map_severity(vuln.get("severity"))
        confidence = active_pack.map_confidence(None)
        evidence_hash = compute_evidence_hash(
            snippet=snippet,
            rule_id=rule_id,
            location=location,
        )
        finding_id = compute_finding_id(
            scanner_name=GRYPE_SCANNER_NAME,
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
                "name": GRYPE_SCANNER_NAME,
                "output_dialect": active_pack.output_dialect,
                "version": scanner_version,
            },
            "severity": severity,
            "timestamps": {"ingested_at": effective_ingested_at},
        }

        description = vuln.get("description")
        if isinstance(description, str) and description:
            finding["message"] = description

        if severity_raw is not None:
            finding["severity_raw"] = severity_raw

        findings.append(finding)

    return build_envelope(
        pack_name=active_pack.name,
        pack_version=active_pack.version,
        findings=findings,
    )


def parse_grype_text(
    text: str,
    *,
    repo_root: str | None = None,
    ingested_at: str | None = None,
    pack: PackDefinition | None = None,
) -> dict[str, Any]:
    """Decode strict RFC 8259 JSON text and parse it as Grype JSON into envelope v0."""
    try:
        decoded = strict_json_loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise GrypeParseError(f"Invalid JSON input: {exc}") from exc
    return parse_grype_dict(
        decoded,
        repo_root=repo_root,
        ingested_at=ingested_at,
        pack=pack,
    )
