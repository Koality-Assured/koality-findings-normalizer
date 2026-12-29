"""Canonical findings envelope v0 schema, hashing, timestamps, and serialization."""

from __future__ import annotations

import hashlib
import importlib.resources
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from findings_normalizer import ENGINE_NAME, ENVELOPE_VERSION, __version__

SCHEMA_FILENAME = "findings-envelope-v0.schema.json"
VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
VALID_CONFIDENCES = ("high", "medium", "low")
_LOCATION_HASH_FIELDS = (
    "path",
    "start_line",
    "start_column",
    "end_line",
    "purl",
    "method",
    "endpoint",
)
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_MAX_JSON_DEPTH = 128
_HEX64_LOOSE_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX64_STRICT_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_RFC3339_UTC_LOOSE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_RFC3339_UTC_STRICT_RE = re.compile(
    r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\Z"
)
_EXT_KEY_LOOSE_RE = re.compile(r"^ext_[a-z0-9]+_[a-z0-9_]+$")
_EXT_KEY_STRICT_RE = re.compile(r"\Aext_[a-z0-9]+_[a-z0-9_]+\Z")
_TOP_LEVEL_KNOWN_KEYS = frozenset({"envelope_version", "engine", "pack", "findings"})
_FINDING_KNOWN_KEYS = frozenset(
    {
        "envelope_version",
        "finding_id",
        "rule_id",
        "rule_version",
        "severity",
        "location",
        "evidence_hash",
        "confidence",
        "scanner",
        "timestamps",
        "message",
        "severity_raw",
        "fingerprint",
    }
)


def _reject_lone_surrogates(obj: Any) -> None:
    """Reject lone UTF-16 surrogates iteratively without triggering RecursionError."""
    stack: list[Any] = [obj]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            if _LONE_SURROGATE_RE.search(current):
                raise ValueError("Lone UTF-16 surrogate not allowed in JSON string")
        elif isinstance(current, dict):
            for key, value in current.items():
                if isinstance(key, str) and _LONE_SURROGATE_RE.search(key):
                    raise ValueError("Lone UTF-16 surrogate not allowed in JSON key")
                stack.append(value)
        elif isinstance(current, list):
            stack.extend(current)


def _check_json_depth(text: str, max_depth: int = _MAX_JSON_DEPTH) -> None:
    """Reject JSON input exceeding max_depth iteratively without recursion."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "[" or ch == "{":
            depth += 1
            if depth > max_depth:
                raise ValueError(
                    f"JSON nesting depth exceeds maximum allowed ({max_depth})"
                )
        elif ch == "]" or ch == "}":
            if depth > 0:
                depth -= 1


def _parse_strict_float(token: str) -> float:
    """Parse a JSON float token and reject values overflowing to non-finite floats."""
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite float not allowed in JSON input: {token!r}")
    return val


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Construct a dict from JSON object pairs while rejecting duplicate keys."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key not allowed: {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> Any:
    """Reject non-RFC-8259 JSON constants (NaN, Infinity, -Infinity)."""
    raise ValueError(f"Non-standard JSON constant not allowed: {token!r}")


def strict_json_loads(text: str) -> Any:
    """Parse JSON strictly per RFC 8259.

    Rejects NaN/Infinity/-Infinity, non-finite floats, duplicate object keys,
    lone UTF-16 surrogates, and excessive nesting depth.
    """
    if _LONE_SURROGATE_RE.search(text):
        raise ValueError("Lone UTF-16 surrogate not allowed in JSON input")
    _check_json_depth(text)
    parsed = json.loads(
        text,
        parse_constant=_reject_json_constant,
        parse_float=_parse_strict_float,
        object_pairs_hook=_reject_duplicate_keys,
    )
    _reject_lone_surrogates(parsed)
    return parsed


def sha256_hex(text: str) -> str:
    """Return lowercase SHA-256 hex digest of UTF-8 encoded text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(obj: Any) -> str:
    """Serialize an object to compact canonical RFC 8259 JSON for hashing."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def serialize_envelope(envelope: dict[str, Any]) -> str:
    """Serialize an envelope deterministically: sorted keys, 2-space indent, LF, trailing newline."""
    return (
        json.dumps(
            envelope,
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).replace("\r\n", "\n")


def compute_evidence_hash(
    *,
    snippet: str | None = None,
    rule_id: str,
    location: dict[str, Any],
) -> str:
    """Compute SHA-256 hex hash of cited evidence snippet or deterministic signature.

    When no snippet is available, hashes canonical JSON of `(rule_id, location)` only
    (excluding `message` so prose edits never churn `finding_id`). Never hashes the full
    source file.
    """
    if snippet is not None and snippet != "":
        return sha256_hex(snippet)

    signature_payload: dict[str, Any] = {
        "location": {
            key: location[key]
            for key in _LOCATION_HASH_FIELDS
            if key in location and location[key] is not None
        },
        "rule_id": rule_id,
    }
    return sha256_hex(canonical_json(signature_payload))


def compute_finding_id(
    *,
    scanner_name: str,
    rule_id: str,
    rule_version: str | None,
    location: dict[str, Any],
    evidence_hash: str,
) -> str:
    """Compute deterministic finding_id over canonical tuple.

    Hash inputs: (scanner.name, rule_id, rule_version, normalized location, evidence_hash).
    Strictly excludes timestamps, ext_* fields, scanner.version, message, severity,
    confidence, and scanner-supplied partialFingerprints.
    """
    normalized_location = {
        key: location[key]
        for key in _LOCATION_HASH_FIELDS
        if key in location and location[key] is not None
    }
    payload = {
        "evidence_hash": evidence_hash,
        "location": normalized_location,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "scanner_name": scanner_name,
    }
    return sha256_hex(canonical_json(payload))


def normalize_rfc3339_utc(value: str) -> str:
    """Parse an RFC 3339 timestamp with timezone and return canonical UTC ending in 'Z'.

    Canonicalization:
    - Converts offsets (e.g. `-05:00`) and lowercase `z` to UTC uppercase `Z`.
    - Microsecond precision follows Python `datetime.fromisoformat` (up to 6 digits);
      trailing zeros in fractional seconds are stripped, and `.000000` is omitted.
    """
    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string")
    if "\n" in value or "\r" in value:
        raise ValueError(f"Invalid RFC 3339 timestamp: {value!r}")
    raw = value.strip()
    if not raw or ("T" not in raw and "t" not in raw):
        raise ValueError(f"Invalid RFC 3339 timestamp: {value!r}")

    iso_candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    parsed = datetime.fromisoformat(iso_candidate)
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp must include a timezone designator: {value!r}")

    try:
        utc_dt = parsed.astimezone(timezone.utc)
    except OverflowError as exc:
        raise ValueError(f"Timestamp out of UTC range: {value!r}") from exc
    if utc_dt.microsecond:
        frac = f"{utc_dt.microsecond:06d}".rstrip("0")
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{frac}Z"
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_envelope(
    *,
    pack_name: str,
    pack_version: str,
    findings: list[dict[str, Any]],
    engine_name: str = ENGINE_NAME,
    engine_version: str = __version__,
) -> dict[str, Any]:
    """Assemble a top-level v0 envelope with fully deterministic finding ordering."""
    sorted_findings = sorted(
        findings,
        key=lambda f: (
            f["finding_id"],
            f["scanner"]["name"],
            f["scanner"]["version"],
            f["rule_id"],
            f["location"]["path"],
            f["location"].get("start_line") or 0,
            f["location"].get("start_column") or 0,
            f["evidence_hash"],
            f["severity"],
            f["confidence"],
            f.get("message") or "",
            f["timestamps"].get("scan_time") or "",
            canonical_json(f),
        ),
    )
    return {
        "engine": {
            "name": engine_name,
            "version": engine_version,
        },
        "envelope_version": ENVELOPE_VERSION,
        "findings": sorted_findings,
        "pack": {
            "name": pack_name,
            "version": pack_version,
        },
    }


def _schema_path() -> Path:
    """Locate the frozen findings-envelope-v0 JSON schema in wheel or source checkout."""
    try:
        pkg_schema = (
            importlib.resources.files("findings_normalizer")
            / "schemas"
            / SCHEMA_FILENAME
        )
        if pkg_schema.is_file():
            return Path(str(pkg_schema))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_schema = Path(__file__).resolve().parents[2] / "schemas" / SCHEMA_FILENAME
    if repo_schema.is_file():
        return repo_schema

    raise FileNotFoundError(f"Could not locate canonical schema {SCHEMA_FILENAME}")


def load_envelope_v0_schema() -> dict[str, Any]:
    """Load the frozen Draft 2020-12 findings envelope v0 schema."""
    return strict_json_loads(_schema_path().read_text(encoding="utf-8"))


def _build_format_checker() -> FormatChecker:
    """Build a FormatChecker that validates RFC 3339 date-time even without optional extras."""
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        normalize_rfc3339_utc(value)
        return True

    return checker


def validate_envelope(
    data: Any,
    schema: dict[str, Any] | None = None,
) -> list[str]:
    """Validate an envelope object against the frozen v0 schema.

    Returns a sorted list of human-readable validation error strings (empty if valid).
    """
    resolved_schema = schema if schema is not None else load_envelope_v0_schema()
    validator = Draft202012Validator(
        resolved_schema, format_checker=_build_format_checker()
    )
    errors: list[str] = []
    for err in validator.iter_errors(data):
        json_path = ".".join(str(part) for part in err.absolute_path) or "$"
        errors.append(f"{json_path}: {err.message}")
    if isinstance(data, dict):
        for key in data:
            if (
                isinstance(key, str)
                and key not in _TOP_LEVEL_KNOWN_KEYS
                and _EXT_KEY_LOOSE_RE.match(key)
                and not _EXT_KEY_STRICT_RE.match(key)
            ):
                errors.append(
                    f"{key!r}: extension key must not contain a trailing newline"
                )
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        for idx, finding in enumerate(data["findings"]):
            if not isinstance(finding, dict):
                continue
            for key in finding:
                if (
                    isinstance(key, str)
                    and key not in _FINDING_KNOWN_KEYS
                    and _EXT_KEY_LOOSE_RE.match(key)
                    and not _EXT_KEY_STRICT_RE.match(key)
                ):
                    errors.append(
                        f"findings.{idx}.{key!r}: "
                        "extension key must not contain a trailing newline"
                    )
            for hex_field in ("finding_id", "evidence_hash"):
                hex_val = finding.get(hex_field)
                if (
                    isinstance(hex_val, str)
                    and _HEX64_LOOSE_RE.match(hex_val)
                    and not _HEX64_STRICT_RE.match(hex_val)
                ):
                    errors.append(
                        f"findings.{idx}.{hex_field}: "
                        "must be exactly 64 lowercase hex characters with no trailing newline"
                    )
            timestamps = finding.get("timestamps")
            if isinstance(timestamps, dict):
                for ts_field in ("scan_time", "ingested_at"):
                    ts_val = timestamps.get(ts_field)
                    if (
                        isinstance(ts_val, str)
                        and _RFC3339_UTC_LOOSE_RE.match(ts_val)
                        and not _RFC3339_UTC_STRICT_RE.match(ts_val)
                    ):
                        errors.append(
                            f"findings.{idx}.timestamps.{ts_field}: "
                            "must be RFC 3339 UTC with no trailing newline"
                        )
            location = finding.get("location")
            if not isinstance(location, dict):
                continue
            start_line = location.get("start_line")
            end_line = location.get("end_line")
            if (
                isinstance(start_line, int)
                and not isinstance(start_line, bool)
                and isinstance(end_line, int)
                and not isinstance(end_line, bool)
                and end_line < start_line
            ):
                errors.append(
                    f"findings.{idx}.location.end_line: "
                    f"end_line ({end_line}) must be >= start_line ({start_line})"
                )
    return sorted(errors)
