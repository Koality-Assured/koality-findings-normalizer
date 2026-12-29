"""SARIF 2.1.0 parser and path normalizer producing findings envelope v0.

Pack mapping notes:
- Severity precedence:
  1. GitHub Code Scanning `properties["security-severity"]` numeric score (0.0-10.0):
     must be a finite non-boolean number (or numeric string).
     >=9.0 -> critical, >=7.0 -> high, >=4.0 -> medium, >0.0 -> low, ==0.0 -> info.
     Result-level only overrides rule-level when valid; invalid/out-of-range/non-finite/bool
     values do not mask a valid rule-level score or level, and are preserved in
     `severity_raw` when falling back to default `info`.
  2. SARIF `level` (non-empty/non-whitespace from result, else rule `defaultConfiguration.level`):
     error -> high, warning -> medium, note -> low, none -> info.
  3. Absent or unmapped values default to `info` (never invented).
  Raw value is preserved in `severity_raw` whenever declared.
- Confidence precedence:
  1. `properties["precision"]` (result, else rule): very-high|high -> high, medium -> medium, low -> low.
  2. `properties["confidence"]` (result, else rule): high|medium|low (case-insensitive).
  3. Pack default when absent: `medium`.
- Timestamps:
  - `scan_time`: derived from run-level `invocations[].endTimeUtc` or `startTimeUtc`
    (never from `result.provenance.firstDetectionTimeUtc`).
  - `ingested_at`: explicit `--ingested-at`, else run-level `scan_time`, else
    `1970-01-01T00:00:00Z`.
  - Canonicalized to UTC uppercase `Z`; trailing fractional zeros stripped.
- Locations: keeps the primary location (`locations[0]`) only per envelope v0 contract.
"""

from __future__ import annotations

import json
import math
import posixpath
import re
from typing import Any
from urllib.parse import unquote, urlsplit

from findings_normalizer import ENVELOPE_VERSION, EPOCH_SENTINEL
from findings_normalizer.schema import (
    build_envelope,
    compute_evidence_hash,
    compute_finding_id,
    normalize_rfc3339_utc,
    strict_json_loads,
)

SARIF_DIALECT = "sarif-2.1.0"
SARIF_VERSION = "2.1.0"
SARIF_PACK_NAME = "sarif-2.1.0"
SARIF_PACK_VERSION = "0.1.0"

_LEVEL_TO_SEVERITY: dict[str, str] = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "info",
}

_PRECISION_TO_CONFIDENCE: dict[str, str] = {
    "very-high": "high",
    "high": "high",
    "medium": "medium",
    "low": "low",
}

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:(?:[/\\]|$)")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_NETWORK_DOUBLE_SLASH_RE = re.compile(r"^//[^/]")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]")
_MAX_BASE_ID_DEPTH = 16
_MAX_UNQUOTE_PASSES = 8


class ParseError(ValueError):
    """Base error raised when scanner output is malformed or contains unsafe paths."""


class SarifParseError(ParseError):
    """Raised when input is not valid SARIF 2.1.0 or contains unsafe paths."""


def _reject_control_chars(value: str, raw: str) -> None:
    if "\x00" in value:
        raise SarifParseError(f"Path contains null byte: {raw!r}")
    if _CONTROL_CHAR_RE.search(value):
        raise SarifParseError(f"Path contains control character: {raw!r}")


def _reject_null_byte(value: str, raw: str) -> None:
    _reject_control_chars(value, raw)


def _check_encoded_traversal_and_schemes(text: str, raw: str) -> str:
    """Decode percent-encoding once for path output while checking multi-pass bypasses.

    Rejects control characters, UNC/network prefixes, disallowed URI schemes,
    and double-encoded '..' traversal segments revealed by repeated unquoting.
    """
    first_decoded = unquote(text) if "%" in text else text
    _reject_control_chars(first_decoded, raw)
    if first_decoded.startswith("\\\\") or _NETWORK_DOUBLE_SLASH_RE.match(
        first_decoded
    ):
        raise SarifParseError(f"Unsupported UNC/network path: {raw!r}")
    if _SCHEME_RE.match(first_decoded) and not _WINDOWS_DRIVE_RE.match(first_decoded):
        raise SarifParseError(f"Unsupported URI scheme in artifact path: {raw!r}")

    current = first_decoded
    for pass_idx in range(1, _MAX_UNQUOTE_PASSES + 1):
        if "%" not in current:
            break
        nxt = unquote(current)
        if nxt == current:
            break
        if pass_idx == _MAX_UNQUOTE_PASSES:
            raise SarifParseError(f"Excessive percent-encoding in path: {raw!r}")
        _reject_control_chars(nxt, raw)
        if nxt.startswith("\\\\") or _NETWORK_DOUBLE_SLASH_RE.match(nxt):
            raise SarifParseError(f"Unsupported UNC/network path: {raw!r}")
        if _SCHEME_RE.match(nxt) and not _WINDOWS_DRIVE_RE.match(nxt):
            raise SarifParseError(f"Unsupported URI scheme in artifact path: {raw!r}")
        segments = nxt.replace("\\", "/").split("/")
        if ".." in segments:
            raise SarifParseError(f"Path traversal rejected in artifact URI: {raw!r}")
        current = nxt

    return first_decoded


def _strip_file_uri_and_slashes(raw: str) -> tuple[str, bool]:
    """Convert file:// URI or filesystem path to POSIX slashes.

    Returns (normalized_posix_path, was_absolute).
    Checks null bytes and control characters before and after percent-decoding,
    rejects UNC/network paths, double-encoded traversal, and non-file URI schemes.
    """
    _reject_control_chars(raw, raw)

    text = raw.strip()
    if not text:
        raise SarifParseError("Path/URI must not be empty")

    if text.lower().startswith("file://"):
        parts = urlsplit(text)
        # Reject unexpected non-local authority unless empty, localhost, or drive-in-netloc.
        if parts.netloc and parts.netloc.lower() != "localhost":
            if re.match(r"^[A-Za-z]:$", parts.netloc):
                decoded_path = unquote(parts.path)
                _reject_control_chars(decoded_path, raw)
                path_text = f"{parts.netloc}{decoded_path}"
            else:
                raise SarifParseError(f"Unsupported file URI authority: {raw!r}")
        else:
            path_text = unquote(parts.path)
            _reject_control_chars(path_text, raw)
        # file:///C:/repo/a.py -> path is /C:/repo/a.py
        if (
            len(path_text) >= 3
            and path_text[0] == "/"
            and _WINDOWS_DRIVE_RE.match(path_text[1:])
        ):
            path_text = path_text[1:]
    else:
        if text.startswith("\\\\"):
            raise SarifParseError(f"Unsupported UNC path: {raw!r}")
        path_text = _check_encoded_traversal_and_schemes(text, raw)

    path_text = path_text.replace("\\", "/")
    is_abs = path_text.startswith("/") or bool(_WINDOWS_DRIVE_RE.match(path_text))
    path_text = re.sub(r"/+", "/", path_text)
    return path_text, is_abs


def _resolve_uri_base(
    uri_base_id: str,
    original_uri_base_ids: dict[str, dict[str, Any]],
) -> str | None:
    """Resolve chained SARIF originalUriBaseIds entries with cycle protection."""
    segments: list[str] = []
    current_id: str | None = uri_base_id
    seen: set[str] = set()

    for _ in range(_MAX_BASE_ID_DEPTH):
        if current_id is None:
            break
        if current_id in seen:
            raise SarifParseError(
                f"Cyclic uriBaseId reference detected: {uri_base_id!r}"
            )
        seen.add(current_id)

        entry = original_uri_base_ids.get(current_id)
        if not isinstance(entry, dict):
            # Per GitHub Code Scanning docs, unmapped %SRCROOT% means repo root.
            if current_id == "%SRCROOT%" and not segments:
                return None
            if not segments:
                return None
            break

        base_uri = entry.get("uri")
        if isinstance(base_uri, str) and base_uri.strip():
            segments.append(base_uri.strip())

        next_id = entry.get("uriBaseId")
        current_id = next_id if isinstance(next_id, str) and next_id.strip() else None
    else:
        raise SarifParseError(f"uriBaseId nesting exceeded limit: {uri_base_id!r}")

    if not segments:
        return None

    segments.reverse()
    joined = segments[0]
    for seg in segments[1:]:
        if (
            seg.lower().startswith("file://")
            or seg.startswith("/")
            or _WINDOWS_DRIVE_RE.match(seg)
        ):
            joined = seg
        else:
            joined = joined.rstrip("/") + "/" + seg.lstrip("/")
    return joined


def _normalize_drive_prefix_for_compare(path: str) -> str:
    """Lowercase Windows drive letter for deterministic prefix comparison."""
    if _WINDOWS_DRIVE_RE.match(path):
        return path[0].lower() + path[1:]
    return path


def _norm_abs_posix(path: str) -> str:
    """Normalize an absolute POSIX or Windows-drive path preserving drive prefix."""
    if _WINDOWS_DRIVE_RE.match(path):
        drive = path[:2]
        rest = path[2:] or "/"
        norm_rest = posixpath.normpath(rest)
        if not norm_rest.startswith("/"):
            norm_rest = "/" + norm_rest
        return drive + norm_rest
    return posixpath.normpath(path)


def _validate_and_normalize_repo_root(repo_root: str) -> str:
    """Normalize and require repo_root to be an absolute path."""
    norm_root_raw, root_is_abs = _strip_file_uri_and_slashes(repo_root)
    if not root_is_abs:
        raise SarifParseError(f"repo_root must be an absolute path: {repo_root!r}")
    return _norm_abs_posix(norm_root_raw).rstrip("/")


def normalize_path(
    uri: str,
    *,
    uri_base_id: str | None = None,
    original_uri_base_ids: dict[str, dict[str, Any]] | None = None,
    repo_root: str | None = None,
) -> str:
    """Normalize a SARIF artifactLocation URI to a safe POSIX relative path.

    Handles:
    - `uriBaseId` resolution via `originalUriBaseIds` (including `%SRCROOT%`).
    - `file://` URI unquoting and scheme stripping (POSIX and Windows drive paths).
    - Null-byte rejection before and after percent-decoding.
    - UNC/network path rejection (`file://server/...`, `\\\\server\\share`, `//server/...`).
    - Windows backslash to POSIX forward-slash conversion.
    - Repo-root prefix stripping when `repo_root` is provided (must be absolute).
    - Rejects any `..` traversal escaping the relative root or `repo_root`.
    """
    if not isinstance(uri, str) or not uri.strip():
        raise SarifParseError("artifactLocation.uri must be a non-empty string")

    norm_root: str | None = None
    if repo_root is not None:
        norm_root = _validate_and_normalize_repo_root(repo_root)

    raw_uri = uri.strip()
    if uri_base_id and original_uri_base_ids:
        resolved_base = _resolve_uri_base(uri_base_id, original_uri_base_ids)
        if resolved_base:
            _, uri_is_abs = _strip_file_uri_and_slashes(raw_uri)
            if not uri_is_abs:
                raw_uri = resolved_base.rstrip("/\\") + "/" + raw_uri.lstrip("/\\")

    posix_path, is_abs = _strip_file_uri_and_slashes(raw_uri)

    if is_abs:
        norm_abs = _norm_abs_posix(posix_path)
        if norm_root is not None:
            cmp_path = _normalize_drive_prefix_for_compare(norm_abs)
            cmp_root = _normalize_drive_prefix_for_compare(norm_root)
            if cmp_path == cmp_root:
                raise SarifParseError(
                    f"Artifact path resolves to repository root itself: {uri!r}"
                )
            prefix = cmp_root + "/"
            if not cmp_path.startswith(prefix):
                raise SarifParseError(
                    f"Artifact path escapes repository root ({repo_root!r}): {uri!r}"
                )
            rel_path = norm_abs[len(prefix) :]
        else:
            if _WINDOWS_DRIVE_RE.match(norm_abs):
                rel_path = norm_abs[2:].lstrip("/")
            else:
                rel_path = norm_abs.lstrip("/")
    else:
        rel_path = posixpath.normpath(posix_path)

    if rel_path in ("", "."):
        raise SarifParseError(f"Artifact path normalizes to empty/root: {uri!r}")

    if rel_path == ".." or rel_path.startswith("../"):
        raise SarifParseError(f"Path traversal rejected in artifact URI: {uri!r}")

    return rel_path


def _sanitize_logical_path(raw: str) -> str:
    """Validate and normalize a SARIF logicalLocation name/FQN."""
    _reject_null_byte(raw, raw)
    decoded = unquote(raw) if "%" in raw else raw
    _reject_null_byte(decoded, raw)
    cleaned = decoded.strip()
    if not cleaned:
        raise SarifParseError("logicalLocation path must not be empty")
    if cleaned.startswith("\\\\") or _NETWORK_DOUBLE_SLASH_RE.match(cleaned):
        raise SarifParseError(f"Unsupported UNC/network logicalLocation: {raw!r}")
    norm = posixpath.normpath(cleaned.replace("\\", "/"))
    if norm in ("", "."):
        raise SarifParseError(f"logicalLocation normalizes to empty/root: {raw!r}")
    if norm == ".." or norm.startswith("../"):
        raise SarifParseError(f"Path traversal rejected in logicalLocation: {raw!r}")
    return norm


def _extract_rule_map(
    run: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Build driver rules list and id->rule map (driver + extensions)."""
    tool = run.get("tool")
    if not isinstance(tool, dict):
        raise SarifParseError("SARIF run.tool must be an object")

    driver = tool.get("driver")
    if not isinstance(driver, dict):
        raise SarifParseError("SARIF run.tool.driver must be an object")

    driver_rules_raw = driver.get("rules")
    driver_rules: list[dict[str, Any]] = []
    rule_map: dict[str, dict[str, Any]] = {}

    if isinstance(driver_rules_raw, list):
        for entry in driver_rules_raw:
            if isinstance(entry, dict):
                driver_rules.append(entry)
                rid = entry.get("id")
                if isinstance(rid, str) and rid:
                    rule_map[rid] = entry

    extensions = tool.get("extensions")
    if isinstance(extensions, list):
        for ext in extensions:
            if not isinstance(ext, dict):
                continue
            ext_rules = ext.get("rules")
            if isinstance(ext_rules, list):
                for entry in ext_rules:
                    if isinstance(entry, dict):
                        rid = entry.get("id")
                        if isinstance(rid, str) and rid and rid not in rule_map:
                            rule_map[rid] = entry

    return driver_rules, rule_map


def _safe_property_dict(obj: dict[str, Any]) -> dict[str, Any]:
    props = obj.get("properties")
    return props if isinstance(props, dict) else {}


def _parse_security_severity(raw: Any) -> float | None:
    """Parse finite non-boolean numeric security-severity in [0.0, 10.0], else None."""
    if raw is None or isinstance(raw, bool):
        return None
    if not isinstance(raw, (int, float, str)):
        return None
    try:
        score = float(raw)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(score) or not (0.0 <= score <= 10.0):
        return None
    return score


def _score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def _map_severity(
    result: dict[str, Any],
    rule: dict[str, Any] | None,
) -> tuple[str, str | None]:
    """Map SARIF security-severity / level to envelope v0 severity and severity_raw."""
    result_props = _safe_property_dict(result)
    rule_props = _safe_property_dict(rule) if rule else {}

    result_sec_raw = result_props.get("security-severity")
    rule_sec_raw = rule_props.get("security-severity")

    result_score = _parse_security_severity(result_sec_raw)
    if result_score is not None:
        return _score_to_severity(result_score), str(result_sec_raw)

    rule_score = _parse_security_severity(rule_sec_raw)
    if rule_score is not None:
        return _score_to_severity(rule_score), str(rule_sec_raw)

    raw_level: str | None = None
    res_level = result.get("level")
    if isinstance(res_level, str) and res_level.strip():
        raw_level = res_level
    elif rule is not None:
        default_cfg = rule.get("defaultConfiguration")
        if isinstance(default_cfg, dict):
            rule_level = default_cfg.get("level")
            if isinstance(rule_level, str) and rule_level.strip():
                raw_level = rule_level

    if raw_level is not None:
        mapped = _LEVEL_TO_SEVERITY.get(raw_level.strip().lower(), "info")
        return mapped, raw_level

    if result_sec_raw is not None:
        return "info", str(result_sec_raw)
    if rule_sec_raw is not None:
        return "info", str(rule_sec_raw)

    return "info", None


def _map_confidence(
    result: dict[str, Any],
    rule: dict[str, Any] | None,
) -> str:
    """Map SARIF precision / confidence property to envelope v0 confidence enum."""
    result_props = _safe_property_dict(result)
    rule_props = _safe_property_dict(rule) if rule else {}

    for props in (result_props, rule_props):
        precision = props.get("precision")
        if isinstance(precision, str):
            mapped = _PRECISION_TO_CONFIDENCE.get(precision.strip().lower())
            if mapped:
                return mapped
        conf = props.get("confidence")
        if isinstance(conf, str):
            lowered = conf.strip().lower()
            if lowered in ("high", "medium", "low"):
                return lowered

    return "medium"


def _extract_run_scan_time(run: dict[str, Any]) -> str | None:
    """Extract optional RFC 3339 UTC scan timestamp from run invocations."""
    invocations = run.get("invocations")
    if not isinstance(invocations, list):
        return None
    for inv in invocations:
        if not isinstance(inv, dict):
            continue
        for key in ("endTimeUtc", "startTimeUtc"):
            val = inv.get(key)
            if isinstance(val, str) and val.strip():
                try:
                    return normalize_rfc3339_utc(val)
                except ValueError:
                    continue
    return None


def _extract_message(result: dict[str, Any]) -> str | None:
    msg = result.get("message")
    if not isinstance(msg, dict):
        return None
    text = msg.get("text")
    if isinstance(text, str) and text:
        return text
    markdown = msg.get("markdown")
    if isinstance(markdown, str) and markdown:
        return markdown
    return None


def _extract_positive_int(mapping: dict[str, Any], key: str) -> int | None:
    val = mapping.get(key)
    if isinstance(val, bool) or not isinstance(val, int):
        return None
    if val >= 1:
        return val
    return None


def _extract_location_and_snippet(
    result: dict[str, Any],
    *,
    original_uri_base_ids: dict[str, dict[str, Any]],
    repo_root: str | None,
) -> tuple[dict[str, Any], str | None]:
    """Extract primary location only (locations[0]) and optional evidence snippet."""
    locations = result.get("locations")
    if locations is not None and not isinstance(locations, list):
        raise SarifParseError("SARIF result.locations must be an array")

    snippet: str | None = None
    location: dict[str, Any] = {"path": "unknown"}

    if not locations:
        return location, snippet

    primary = locations[0]
    if not isinstance(primary, dict):
        raise SarifParseError("SARIF result.locations[0] must be an object")

    physical = primary.get("physicalLocation")
    if isinstance(physical, dict):
        artifact = physical.get("artifactLocation")
        if isinstance(artifact, dict) and artifact.get("uri") is not None:
            uri = artifact.get("uri")
            uri_base_id = artifact.get("uriBaseId")
            norm_path = normalize_path(
                uri,
                uri_base_id=uri_base_id if isinstance(uri_base_id, str) else None,
                original_uri_base_ids=original_uri_base_ids,
                repo_root=repo_root,
            )
            location["path"] = norm_path

        region = physical.get("region")
        if isinstance(region, dict):
            start_line = _extract_positive_int(region, "startLine")
            if start_line is not None:
                location["start_line"] = start_line
            start_col = _extract_positive_int(region, "startColumn")
            if start_col is not None:
                location["start_column"] = start_col
            end_line = _extract_positive_int(region, "endLine")
            if end_line is not None:
                if start_line is not None and end_line < start_line:
                    raise SarifParseError(
                        f"SARIF region endLine ({end_line}) must be >= startLine ({start_line})"
                    )
                location["end_line"] = end_line
            region_snippet = region.get("snippet")
            if isinstance(region_snippet, dict) and isinstance(
                region_snippet.get("text"), str
            ):
                snippet = region_snippet["text"]

        if not snippet:
            ctx_region = physical.get("contextRegion")
            if isinstance(ctx_region, dict):
                ctx_snippet = ctx_region.get("snippet")
                if isinstance(ctx_snippet, dict) and isinstance(
                    ctx_snippet.get("text"), str
                ):
                    snippet = ctx_snippet["text"]
    else:
        logical_locs = primary.get("logicalLocations")
        if isinstance(logical_locs, list) and logical_locs:
            first_logical = logical_locs[0]
            if isinstance(first_logical, dict):
                fqn = first_logical.get("fullyQualifiedName") or first_logical.get(
                    "name"
                )
                if isinstance(fqn, str) and fqn.strip():
                    location["path"] = _sanitize_logical_path(fqn)

    return location, snippet


def _extract_partial_fingerprints(result: dict[str, Any]) -> dict[str, str] | None:
    """Pass through SARIF partialFingerprints as a string-to-string dict.

    Rejects non-object containers or non-string keys/values loudly.
    """
    raw = result.get("partialFingerprints")
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise SarifParseError("SARIF result.partialFingerprints must be an object")
    fp: dict[str, str] = {}
    for key, val in sorted(raw.items()):
        if not isinstance(key, str) or not isinstance(val, str):
            raise SarifParseError(
                f"SARIF result.partialFingerprints entries must be strings (got {key!r}: {val!r})"
            )
        fp[key] = val
    return fp or None


def _resolve_rule_and_id(
    result: dict[str, Any],
    driver_rules: list[dict[str, Any]],
    rule_map: dict[str, dict[str, Any]],
) -> tuple[str, dict[str, Any] | None]:
    """Resolve rule_id and associated rule descriptor object."""
    rule_id = result.get("ruleId")
    rule_ref = result.get("rule") if isinstance(result.get("rule"), dict) else None
    rule_obj: dict[str, Any] | None = None
    explicit_rule_id: str | None = None

    if isinstance(rule_id, str) and rule_id:
        explicit_rule_id = rule_id
    elif rule_ref and isinstance(rule_ref.get("id"), str) and rule_ref["id"]:
        rule_id = rule_ref["id"]
        explicit_rule_id = rule_id

    if explicit_rule_id:
        rule_obj = rule_map.get(explicit_rule_id)

    if rule_obj is None:
        rule_index = result.get("ruleIndex")
        if rule_index is None and rule_ref is not None:
            rule_index = rule_ref.get("index")
        if (
            isinstance(rule_index, int)
            and not isinstance(rule_index, bool)
            and 0 <= rule_index < len(driver_rules)
        ):
            indexed_rule = driver_rules[rule_index]
            indexed_id = indexed_rule.get("id")
            # Do not attach ruleIndex metadata when an explicit rule ID disagrees with it.
            if (
                explicit_rule_id is None
                or not isinstance(indexed_id, str)
                or indexed_id == explicit_rule_id
            ):
                rule_obj = indexed_rule
                if (
                    explicit_rule_id is None
                    and isinstance(indexed_id, str)
                    and indexed_id
                ):
                    rule_id = indexed_id

    if not isinstance(rule_id, str) or not rule_id:
        rule_id = "unknown-rule"

    return rule_id, rule_obj


def _extract_rule_version(
    result: dict[str, Any], rule: dict[str, Any] | None
) -> str | None:
    """Return rule revision if explicitly declared by the scanner, else None."""
    if isinstance(rule, dict):
        for key in ("semanticVersion", "version"):
            val = rule.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    rule_ref = result.get("rule")
    if isinstance(rule_ref, dict):
        val = rule_ref.get("version")
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def parse_sarif_dict(
    data: Any,
    *,
    repo_root: str | None = None,
    ingested_at: str | None = None,
) -> dict[str, Any]:
    """Parse a decoded SARIF 2.1.0 document into a canonical findings envelope v0."""
    if not isinstance(data, dict):
        raise SarifParseError("SARIF document root must be a JSON object")

    version = data.get("version")
    if version != SARIF_VERSION:
        raise SarifParseError(
            f"Unsupported or missing SARIF version: {version!r} (expected {SARIF_VERSION!r})"
        )

    runs = data.get("runs")
    if not isinstance(runs, list):
        raise SarifParseError("SARIF document must contain a 'runs' array")

    if repo_root is not None:
        _validate_and_normalize_repo_root(repo_root)

    normalized_ingested_override: str | None = None
    if ingested_at is not None:
        normalized_ingested_override = normalize_rfc3339_utc(ingested_at)

    findings: list[dict[str, Any]] = []

    for run_idx, run in enumerate(runs):
        if not isinstance(run, dict):
            raise SarifParseError(f"SARIF runs[{run_idx}] must be an object")

        driver_rules, rule_map = _extract_rule_map(run)
        driver = run["tool"]["driver"]
        raw_name = driver.get("name")
        scanner_name = (
            raw_name.strip()
            if isinstance(raw_name, str) and raw_name.strip()
            else "unknown"
        )
        raw_version = driver.get("semanticVersion") or driver.get("version")
        scanner_version = (
            raw_version.strip()
            if isinstance(raw_version, str) and raw_version.strip()
            else "unknown"
        )

        orig_base_ids_raw = run.get("originalUriBaseIds")
        original_uri_base_ids: dict[str, dict[str, Any]] = (
            {
                k: v
                for k, v in orig_base_ids_raw.items()
                if isinstance(k, str) and isinstance(v, dict)
            }
            if isinstance(orig_base_ids_raw, dict)
            else {}
        )

        run_scan_time = _extract_run_scan_time(run)
        if normalized_ingested_override is not None:
            effective_ingested_at = normalized_ingested_override
        elif run_scan_time is not None:
            effective_ingested_at = run_scan_time
        else:
            effective_ingested_at = EPOCH_SENTINEL

        results = run.get("results")
        if results is None:
            continue
        if not isinstance(results, list):
            raise SarifParseError(f"SARIF runs[{run_idx}].results must be an array")

        for res_idx, result in enumerate(results):
            if not isinstance(result, dict):
                raise SarifParseError(
                    f"SARIF runs[{run_idx}].results[{res_idx}] must be an object"
                )

            rule_id, rule_obj = _resolve_rule_and_id(result, driver_rules, rule_map)
            rule_version = _extract_rule_version(result, rule_obj)
            severity, severity_raw = _map_severity(result, rule_obj)
            confidence = _map_confidence(result, rule_obj)
            message = _extract_message(result)
            location, snippet = _extract_location_and_snippet(
                result,
                original_uri_base_ids=original_uri_base_ids,
                repo_root=repo_root,
            )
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

            timestamps: dict[str, str] = {"ingested_at": effective_ingested_at}
            if run_scan_time is not None:
                timestamps["scan_time"] = run_scan_time

            finding: dict[str, Any] = {
                "confidence": confidence,
                "envelope_version": ENVELOPE_VERSION,
                "evidence_hash": evidence_hash,
                "finding_id": finding_id,
                "location": location,
                "rule_id": rule_id,
                "rule_version": rule_version,
                "scanner": {
                    "dialect_version": SARIF_VERSION,
                    "name": scanner_name,
                    "output_dialect": SARIF_DIALECT,
                    "version": scanner_version,
                },
                "severity": severity,
                "timestamps": timestamps,
            }
            if message is not None:
                finding["message"] = message
            if severity_raw is not None:
                finding["severity_raw"] = severity_raw
            fingerprint = _extract_partial_fingerprints(result)
            if fingerprint is not None:
                finding["fingerprint"] = fingerprint

            findings.append(finding)

    return build_envelope(
        pack_name=SARIF_PACK_NAME,
        pack_version=SARIF_PACK_VERSION,
        findings=findings,
    )


def parse_sarif_text(
    text: str,
    *,
    repo_root: str | None = None,
    ingested_at: str | None = None,
) -> dict[str, Any]:
    """Decode strict RFC 8259 JSON text and parse it as SARIF 2.1.0 into envelope v0."""
    try:
        decoded = strict_json_loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise SarifParseError(f"Invalid JSON input: {exc}") from exc
    return parse_sarif_dict(decoded, repo_root=repo_root, ingested_at=ingested_at)
