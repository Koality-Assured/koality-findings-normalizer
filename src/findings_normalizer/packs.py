"""Loader and validator for versioned dialect parsing packs."""

from __future__ import annotations

import importlib.resources
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from findings_normalizer.schema import (
    VALID_CONFIDENCES,
    VALID_SEVERITIES,
    strict_json_loads,
)


class PackError(ValueError):
    """Raised when a dialect parsing pack cannot be found or is invalid."""


@dataclass(frozen=True)
class PackDefinition:
    """Immutable versioned dialect parsing pack loaded from JSON data."""

    name: str
    version: str
    output_dialect: str
    default_dialect_version: str
    severity_map: dict[str, str]
    default_severity: str
    confidence_map: dict[str, str]
    default_confidence: str
    sources: dict[str, str]

    def map_severity(self, raw: Any) -> tuple[str, str | None]:
        """Map raw scanner severity using the pack table, preserving severity_raw."""
        if raw is None:
            return self.default_severity, None
        raw_str = raw if isinstance(raw, str) else str(raw)
        key = raw_str.strip().upper()
        if not key:
            return self.default_severity, raw_str
        return self.severity_map.get(key, self.default_severity), raw_str

    def map_confidence(self, raw: Any) -> str:
        """Map raw scanner confidence using the pack table or return pack default."""
        if isinstance(raw, str):
            key = raw.strip().upper()
            if key in self.confidence_map:
                return self.confidence_map[key]
        return self.default_confidence


def _pack_path(pack_name: str) -> Path:
    """Locate a pack JSON file in installed wheel resources or source checkout."""
    if not pack_name or "/" in pack_name or "\\" in pack_name or ".." in pack_name:
        raise PackError(f"Invalid pack name: {pack_name!r}")
    filename = f"{pack_name}.json"

    try:
        pkg_pack = importlib.resources.files("findings_normalizer") / "packs" / filename
        if pkg_pack.is_file():
            return Path(str(pkg_pack))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_pack = Path(__file__).resolve().parents[2] / "packs" / filename
    if repo_pack.is_file():
        return repo_pack

    raise PackError(f"Could not locate parsing pack {filename!r}")


def _require_non_empty_str(data: dict[str, Any], key: str, pack_name: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise PackError(f"Pack {pack_name!r} field {key!r} must be a non-empty string")
    return value.strip()


def _validate_enum_map(
    raw_map: Any,
    *,
    key: str,
    allowed_values: tuple[str, ...],
    pack_name: str,
) -> dict[str, str]:
    if not isinstance(raw_map, dict):
        raise PackError(f"Pack {pack_name!r} field {key!r} must be an object")
    normalized: dict[str, str] = {}
    for raw_k, raw_v in raw_map.items():
        if not isinstance(raw_k, str) or not raw_k.strip():
            raise PackError(
                f"Pack {pack_name!r} {key!r} keys must be non-empty strings"
            )
        if not isinstance(raw_v, str) or raw_v not in allowed_values:
            raise PackError(
                f"Pack {pack_name!r} {key!r}[{raw_k!r}] has invalid value {raw_v!r} "
                f"(expected one of {allowed_values})"
            )
        normalized[raw_k.strip().upper()] = raw_v
    return normalized


def load_pack(pack_name: str) -> PackDefinition:
    """Load and validate a versioned parsing pack JSON file by name."""
    path = _pack_path(pack_name)
    try:
        raw_text = path.read_text(encoding="utf-8")
        data = strict_json_loads(raw_text)
    except (OSError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise PackError(f"Failed to load pack {pack_name!r}: {exc}") from exc

    if not isinstance(data, dict):
        raise PackError(f"Pack {pack_name!r} root must be a JSON object")

    name = _require_non_empty_str(data, "name", pack_name)
    if name != pack_name:
        raise PackError(
            f"Pack name mismatch: requested {pack_name!r} but file declares {name!r}"
        )
    version = _require_non_empty_str(data, "version", pack_name)
    output_dialect = _require_non_empty_str(data, "output_dialect", pack_name)
    default_dialect_version = _require_non_empty_str(
        data, "default_dialect_version", pack_name
    )

    default_severity = _require_non_empty_str(data, "default_severity", pack_name)
    if default_severity not in VALID_SEVERITIES:
        raise PackError(
            f"Pack {pack_name!r} default_severity {default_severity!r} not in {VALID_SEVERITIES}"
        )

    default_confidence = _require_non_empty_str(data, "default_confidence", pack_name)
    if default_confidence not in VALID_CONFIDENCES:
        raise PackError(
            f"Pack {pack_name!r} default_confidence {default_confidence!r} not in {VALID_CONFIDENCES}"
        )

    severity_map = _validate_enum_map(
        data.get("severity_map"),
        key="severity_map",
        allowed_values=VALID_SEVERITIES,
        pack_name=pack_name,
    )
    confidence_map = _validate_enum_map(
        data.get("confidence_map"),
        key="confidence_map",
        allowed_values=VALID_CONFIDENCES,
        pack_name=pack_name,
    )

    raw_sources = data.get("sources")
    sources: dict[str, str] = {}
    if raw_sources is not None:
        if not isinstance(raw_sources, dict):
            raise PackError(f"Pack {pack_name!r} field 'sources' must be an object")
        for sk, sv in raw_sources.items():
            if not isinstance(sk, str) or not isinstance(sv, str):
                raise PackError(
                    f"Pack {pack_name!r} 'sources' entries must be string-to-string"
                )
            sources[sk] = sv

    return PackDefinition(
        name=name,
        version=version,
        output_dialect=output_dialect,
        default_dialect_version=default_dialect_version,
        severity_map=severity_map,
        default_severity=default_severity,
        confidence_map=confidence_map,
        default_confidence=default_confidence,
        sources=sources,
    )
