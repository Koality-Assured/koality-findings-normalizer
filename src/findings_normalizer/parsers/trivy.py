"""Trivy JSON (--format json) parser producing findings envelope v0 via versioned pack."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import unquote

from findings_normalizer import ENVELOPE_VERSION, EPOCH_SENTINEL
from findings_normalizer.packs import PackDefinition, load_pack
from findings_normalizer.parsers.sarif import (
    _NETWORK_DOUBLE_SLASH_RE,
    _WINDOWS_DRIVE_RE,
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

TRIVY_DIALECT = "trivy"
TRIVY_SCANNER_NAME = "trivy"
_BLOCKED_URI_SCHEMES = frozenset(
    {
        "about",
        "data",
        "dict",
        "expect",
        "file",
        "ftp",
        "ftps",
        "glob",
        "gopher",
        "http",
        "https",
        "jar",
        "javascript",
        "ldap",
        "ldaps",
        "mailto",
        "phar",
        "php",
        "sftp",
        "ssh",
        "tel",
        "telnet",
        "urn",
        "vbscript",
        "ws",
        "wss",
        "zip",
    }
)
_SINGLE_LETTER_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_OCI_IMAGE_REF_RE = re.compile(
    r"^(?:(?P<registry>[A-Za-z0-9][A-Za-z0-9.-]+:[0-9]{1,5})/)?"
    r"(?P<repo>[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*)"
    r"(?::(?P<tag>[A-Za-z0-9_][A-Za-z0-9._-]{0,127})|@sha256:[0-9a-f]{64})"
    r"(?: \((?P<os_suffix>[A-Za-z0-9][A-Za-z0-9 ._-]*)\))?$"
)


class TrivyParseError(ParseError):
    """Raised when input is not valid Trivy JSON output or contains unsafe paths."""


def _first_non_empty_str(*values: Any) -> str | None:
    for val in values:
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _is_safe_oci_image_ref(text: str) -> bool:
    """Strictly validate an OCI image reference with optional Trivy OS suffix.

    Rejects percent-encoding, backslashes, Windows drive prefixes, URI schemes,
    empty/dot/dot-dot segments, and '..' anywhere in repo segments, tags, or suffix.
    """
    if (
        "%" in text
        or "\\" in text
        or "://" in text
        or text.startswith("/")
        or _NETWORK_DOUBLE_SLASH_RE.match(text)
        or _WINDOWS_DRIVE_RE.match(text)
        or _SINGLE_LETTER_PREFIX_RE.match(text)
    ):
        return False

    if ":" in text:
        prefix = text.split(":", 1)[0].lower()
        if prefix in _BLOCKED_URI_SCHEMES:
            return False

    match = _OCI_IMAGE_REF_RE.match(text)
    if match is None:
        return False

    registry = match.group("registry")
    if registry is not None:
        reg_host = registry.split(":", 1)[0]
        if ".." in reg_host or reg_host.startswith(".") or reg_host.endswith("."):
            return False

    repo = match.group("repo")
    for seg in repo.split("/"):
        if seg in ("", ".", "..") or ".." in seg:
            return False

    tag = match.group("tag")
    if tag is not None and ".." in tag:
        return False

    os_suffix = match.group("os_suffix")
    if os_suffix is not None and ".." in os_suffix:
        return False

    return True


def _normalize_trivy_path(
    raw: Any,
    *,
    repo_root: str | None,
    allow_image_ref: bool = False,
) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise TrivyParseError("Trivy target/path must be a non-empty string")
    if "\x00" in raw:
        raise TrivyParseError(f"Path contains null byte: {raw!r}")

    text = raw.strip()
    decoded = unquote(text) if "%" in text else text
    if "\x00" in decoded:
        raise TrivyParseError(f"Path contains null byte: {raw!r}")

    if (
        allow_image_ref
        and not text.lower().startswith("file://")
        and not _WINDOWS_DRIVE_RE.match(decoded)
        and ":" in decoded
    ):
        if _is_safe_oci_image_ref(text):
            return text
        raise TrivyParseError(
            f"Unsupported URI scheme or invalid OCI image target: {raw!r}"
        )

    try:
        return normalize_path(raw, repo_root=repo_root)
    except SarifParseError as exc:
        raise TrivyParseError(str(exc)) from exc


def _extract_scan_time(data: dict[str, Any]) -> str | None:
    created_at = data.get("CreatedAt")
    if isinstance(created_at, str) and created_at.strip():
        try:
            return normalize_rfc3339_utc(created_at)
        except ValueError:
            return None
    return None


def _extract_misconfig_snippet(cause_meta: dict[str, Any]) -> str | None:
    code = cause_meta.get("Code")
    if not isinstance(code, dict):
        return None
    lines = code.get("Lines")
    if not isinstance(lines, list):
        return None

    cause_lines: list[str] = []
    all_lines: list[str] = []
    for entry in lines:
        if not isinstance(entry, dict):
            continue
        content = entry.get("Content")
        if not isinstance(content, str):
            continue
        all_lines.append(content)
        if entry.get("IsCause") is True:
            cause_lines.append(content)

    selected = cause_lines or all_lines
    joined = "\n".join(selected)
    return joined if joined else None


def _parse_vulnerability(
    vuln: dict[str, Any],
    *,
    target_path: str,
    repo_root: str | None,
    pack: PackDefinition,
    scanner_version: str,
    dialect_version: str,
    scan_time: str | None,
    ingested_at: str,
    res_idx: int,
    vuln_idx: int,
) -> dict[str, Any]:
    raw_rule_id = vuln.get("VulnerabilityID")
    if not isinstance(raw_rule_id, str) or not raw_rule_id.strip():
        raise TrivyParseError(
            f"Trivy Results[{res_idx}].Vulnerabilities[{vuln_idx}].VulnerabilityID "
            "must be a non-empty string"
        )
    rule_id = raw_rule_id.strip()

    pkg_path_raw = vuln.get("PkgPath")
    if isinstance(pkg_path_raw, str) and pkg_path_raw.strip():
        loc_path = _normalize_trivy_path(pkg_path_raw, repo_root=repo_root)
    else:
        loc_path = target_path

    location: dict[str, Any] = {"path": loc_path}

    purl: str | None = None
    pkg_ident = vuln.get("PkgIdentifier")
    if isinstance(pkg_ident, dict):
        raw_purl = pkg_ident.get("PURL")
        if isinstance(raw_purl, str) and raw_purl.strip():
            purl = raw_purl.strip()
            location["purl"] = purl

    # Non-line-addressed dependency findings intentionally omit start_line/end_line.
    pkg_name = vuln.get("PkgName")
    installed_ver = vuln.get("InstalledVersion")
    snippet: str | None = None
    if (
        isinstance(pkg_name, str)
        and pkg_name.strip()
        and isinstance(installed_ver, str)
        and installed_ver.strip()
    ):
        snippet = f"{pkg_name.strip()}@{installed_ver.strip()}"
    elif purl is not None:
        snippet = purl

    severity, severity_raw = pack.map_severity(vuln.get("Severity"))
    confidence = pack.map_confidence(None)
    evidence_hash = compute_evidence_hash(
        snippet=snippet,
        rule_id=rule_id,
        location=location,
    )
    finding_id = compute_finding_id(
        scanner_name=TRIVY_SCANNER_NAME,
        rule_id=rule_id,
        rule_version=None,
        location=location,
        evidence_hash=evidence_hash,
    )

    timestamps: dict[str, str] = {"ingested_at": ingested_at}
    if scan_time is not None:
        timestamps["scan_time"] = scan_time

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
            "name": TRIVY_SCANNER_NAME,
            "output_dialect": pack.output_dialect,
            "version": scanner_version,
        },
        "severity": severity,
        "timestamps": timestamps,
    }

    title = vuln.get("Title")
    description = vuln.get("Description")
    if isinstance(title, str) and title:
        finding["message"] = title
    elif isinstance(description, str) and description:
        finding["message"] = description

    if severity_raw is not None:
        finding["severity_raw"] = severity_raw

    return finding


def _parse_misconfiguration(
    misconfig: dict[str, Any],
    *,
    target_path: str,
    pack: PackDefinition,
    scanner_version: str,
    dialect_version: str,
    scan_time: str | None,
    ingested_at: str,
    res_idx: int,
    mc_idx: int,
) -> dict[str, Any]:
    raw_rule_id = _first_non_empty_str(misconfig.get("ID"), misconfig.get("AVDID"))
    if raw_rule_id is None:
        raise TrivyParseError(
            f"Trivy Results[{res_idx}].Misconfigurations[{mc_idx}].ID "
            "must be a non-empty string"
        )
    rule_id = raw_rule_id

    location: dict[str, Any] = {"path": target_path}
    cause_meta = misconfig.get("CauseMetadata")
    cause_dict = cause_meta if isinstance(cause_meta, dict) else {}

    start_line = _extract_positive_int(cause_dict, "StartLine")
    if start_line is not None:
        location["start_line"] = start_line
    end_line = _extract_positive_int(cause_dict, "EndLine")
    if end_line is not None:
        if start_line is not None and end_line < start_line:
            raise TrivyParseError(
                f"Trivy CauseMetadata.EndLine ({end_line}) must be >= StartLine ({start_line})"
            )
        location["end_line"] = end_line

    snippet = _extract_misconfig_snippet(cause_dict)
    severity, severity_raw = pack.map_severity(misconfig.get("Severity"))
    confidence = pack.map_confidence(None)
    evidence_hash = compute_evidence_hash(
        snippet=snippet,
        rule_id=rule_id,
        location=location,
    )
    finding_id = compute_finding_id(
        scanner_name=TRIVY_SCANNER_NAME,
        rule_id=rule_id,
        rule_version=None,
        location=location,
        evidence_hash=evidence_hash,
    )

    timestamps: dict[str, str] = {"ingested_at": ingested_at}
    if scan_time is not None:
        timestamps["scan_time"] = scan_time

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
            "name": TRIVY_SCANNER_NAME,
            "output_dialect": pack.output_dialect,
            "version": scanner_version,
        },
        "severity": severity,
        "timestamps": timestamps,
    }

    for msg_key in ("Message", "Title", "Description"):
        val = misconfig.get(msg_key)
        if isinstance(val, str) and val:
            finding["message"] = val
            break

    if severity_raw is not None:
        finding["severity_raw"] = severity_raw

    return finding


def parse_trivy_dict(
    data: Any,
    *,
    repo_root: str | None = None,
    ingested_at: str | None = None,
    pack: PackDefinition | None = None,
) -> dict[str, Any]:
    """Parse a decoded Trivy JSON document into canonical findings envelope v0."""
    if not isinstance(data, dict):
        raise TrivyParseError("Trivy document root must be a JSON object")

    if "SchemaVersion" not in data and "Results" not in data:
        raise TrivyParseError(
            "Trivy document must contain 'SchemaVersion' or 'Results'"
        )

    active_pack = pack if pack is not None else load_pack(TRIVY_DIALECT)

    dialect_version = active_pack.default_dialect_version
    if "SchemaVersion" in data:
        schema_ver = data["SchemaVersion"]
        if type(schema_ver) is not int or schema_ver != 2:
            raise TrivyParseError(
                f"Unsupported Trivy SchemaVersion: {schema_ver!r} (expected integer 2)"
            )
        dialect_version = str(schema_ver)

    results = data.get("Results")
    if results is not None and not isinstance(results, list):
        raise TrivyParseError("Trivy document 'Results' must be an array")

    if repo_root is not None:
        try:
            normalize_path("placeholder.txt", repo_root=repo_root)
        except SarifParseError as exc:
            raise TrivyParseError(str(exc)) from exc

    scan_time = _extract_scan_time(data)
    if ingested_at is not None:
        effective_ingested_at = normalize_rfc3339_utc(ingested_at)
    elif scan_time is not None:
        effective_ingested_at = scan_time
    else:
        effective_ingested_at = EPOCH_SENTINEL

    metadata = data.get("Metadata")
    scanner_version = "unknown"
    if isinstance(metadata, dict):
        raw_ver = metadata.get("Version")
        if isinstance(raw_ver, str) and raw_ver.strip():
            scanner_version = raw_ver.strip()

    findings: list[dict[str, Any]] = []
    for res_idx, result in enumerate(results or []):
        if not isinstance(result, dict):
            raise TrivyParseError(f"Trivy Results[{res_idx}] must be an object")

        target_path = _normalize_trivy_path(
            result.get("Target"),
            repo_root=repo_root,
            allow_image_ref=True,
        )

        vulns = result.get("Vulnerabilities")
        if vulns is not None and not isinstance(vulns, list):
            raise TrivyParseError(
                f"Trivy Results[{res_idx}].Vulnerabilities must be an array"
            )
        for vuln_idx, vuln in enumerate(vulns or []):
            if not isinstance(vuln, dict):
                raise TrivyParseError(
                    f"Trivy Results[{res_idx}].Vulnerabilities[{vuln_idx}] must be an object"
                )
            findings.append(
                _parse_vulnerability(
                    vuln,
                    target_path=target_path,
                    repo_root=repo_root,
                    pack=active_pack,
                    scanner_version=scanner_version,
                    dialect_version=dialect_version,
                    scan_time=scan_time,
                    ingested_at=effective_ingested_at,
                    res_idx=res_idx,
                    vuln_idx=vuln_idx,
                )
            )

        misconfigs = result.get("Misconfigurations")
        if misconfigs is not None and not isinstance(misconfigs, list):
            raise TrivyParseError(
                f"Trivy Results[{res_idx}].Misconfigurations must be an array"
            )
        for mc_idx, misconfig in enumerate(misconfigs or []):
            if not isinstance(misconfig, dict):
                raise TrivyParseError(
                    f"Trivy Results[{res_idx}].Misconfigurations[{mc_idx}] must be an object"
                )
            findings.append(
                _parse_misconfiguration(
                    misconfig,
                    target_path=target_path,
                    pack=active_pack,
                    scanner_version=scanner_version,
                    dialect_version=dialect_version,
                    scan_time=scan_time,
                    ingested_at=effective_ingested_at,
                    res_idx=res_idx,
                    mc_idx=mc_idx,
                )
            )

    return build_envelope(
        pack_name=active_pack.name,
        pack_version=active_pack.version,
        findings=findings,
    )


def parse_trivy_text(
    text: str,
    *,
    repo_root: str | None = None,
    ingested_at: str | None = None,
    pack: PackDefinition | None = None,
) -> dict[str, Any]:
    """Decode strict RFC 8259 JSON text and parse it as Trivy JSON into envelope v0."""
    try:
        decoded = strict_json_loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise TrivyParseError(f"Invalid JSON input: {exc}") from exc
    return parse_trivy_dict(
        decoded,
        repo_root=repo_root,
        ingested_at=ingested_at,
        pack=pack,
    )
