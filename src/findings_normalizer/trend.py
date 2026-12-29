"""Deterministic baseline diff and trend summary views (Slice 4).

Classifies findings across runs strictly by ``finding_id`` (64 lowercase hex
SHA-256 characters) into ``new``, ``fixed``, and ``persistent`` sets:
- ``new``: present in current run, absent in baseline (previous run).
- ``fixed``: present in baseline (previous run), absent in current run.
- ``persistent``: present in both baseline (previous run) and current run.

Duplicate ``finding_id`` handling:
- When an input envelope was not deduplicated and contains multiple findings
  sharing the same ``finding_id``, they collapse into a single keyed entry for
  classification and trend tracking while preserving the exact occurrence count
  (``duplicate_count = total_findings - unique_findings`` and per-run
  ``history[].count``).
- The representative finding for each duplicate group is chosen deterministically:
  1. Highest ``severity`` (critical > high > medium > low > info).
  2. Highest ``confidence`` (high > medium > low).
  3. Lexicographically smallest ``canonical_json(finding)``.
  Input order never changes output bytes.

Output formats:
- Top-level Envelope v0 additive extension ``ext_normalizer_baseline_diff``:
  compact deterministic counts and sorted ``new`` / ``fixed`` / ``persistent``
  ``finding_id`` lists (no host filesystem paths or wall-clock timestamps).
- Standalone Trend Summary v0 JSON conforming to
  ``schemas/trend-summary-v0.schema.json`` (``trend_schema_version: "0"``).
"""

from __future__ import annotations

import importlib.resources
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from findings_normalizer import ENGINE_NAME, __version__
from findings_normalizer.safe_io import has_disallowed_control_char
from findings_normalizer.schema import (
    VALID_SEVERITIES,
    canonical_json,
    normalize_rfc3339_utc,
    strict_json_loads,
    validate_envelope,
)

TREND_SCHEMA_VERSION = "0"
TREND_SCHEMA_FILENAME = "trend-summary-v0.schema.json"
EXT_BASELINE_DIFF = "ext_normalizer_baseline_diff"

_HEX64_STRICT_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_RFC3339_UTC_STRICT_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z\Z"
)

_SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

_CONFIDENCE_RANK: dict[str, int] = {
    "high": 2,
    "medium": 1,
    "low": 0,
}


class BaselineError(ValueError):
    """Raised when a baseline or trend-input envelope is malformed or invalid."""


@dataclass(frozen=True)
class BaselineDiff:
    """Deterministic classification of findings comparing baseline to current run."""

    baseline_total: int
    baseline_unique: int
    baseline_duplicates: int
    current_total: int
    current_unique: int
    current_duplicates: int
    new_ids: tuple[str, ...]
    fixed_ids: tuple[str, ...]
    persistent_ids: tuple[str, ...]

    def to_extension_dict(self) -> dict[str, Any]:
        """Serialize as the compact Envelope v0 ``ext_normalizer_baseline_diff`` object."""
        return {
            "counts": {
                "baseline_duplicates": self.baseline_duplicates,
                "baseline_total": self.baseline_total,
                "baseline_unique": self.baseline_unique,
                "current_duplicates": self.current_duplicates,
                "current_total": self.current_total,
                "current_unique": self.current_unique,
                "fixed": len(self.fixed_ids),
                "new": len(self.new_ids),
                "persistent": len(self.persistent_ids),
            },
            "fixed": list(self.fixed_ids),
            "new": list(self.new_ids),
            "persistent": list(self.persistent_ids),
            "schema_version": TREND_SCHEMA_VERSION,
        }


def _check_no_control_chars(value: Any, field_name: str) -> None:
    """Reject control/format characters before any stripping on identity/metadata strings."""
    if isinstance(value, str) and has_disallowed_control_char(value):
        raise BaselineError(
            f"Field {field_name!r} contains disallowed control character: {value!r}"
        )


def _validate_identity_controls(envelope: dict[str, Any]) -> None:
    """Reject control characters in identity/metadata fields of an input envelope."""
    engine = envelope.get("engine")
    if isinstance(engine, dict):
        _check_no_control_chars(engine.get("name"), "engine.name")
        _check_no_control_chars(engine.get("version"), "engine.version")
    pack = envelope.get("pack")
    if isinstance(pack, dict):
        _check_no_control_chars(pack.get("name"), "pack.name")
        _check_no_control_chars(pack.get("version"), "pack.version")

    findings = envelope.get("findings")
    if not isinstance(findings, list):
        return
    for idx, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue
        prefix = f"findings.{idx}"
        _check_no_control_chars(finding.get("rule_id"), f"{prefix}.rule_id")
        _check_no_control_chars(finding.get("rule_version"), f"{prefix}.rule_version")
        location = finding.get("location")
        if isinstance(location, dict):
            for key in ("path", "purl", "method", "endpoint"):
                _check_no_control_chars(location.get(key), f"{prefix}.location.{key}")
        scanner = finding.get("scanner")
        if isinstance(scanner, dict):
            for key in ("name", "version", "output_dialect", "dialect_version"):
                _check_no_control_chars(scanner.get(key), f"{prefix}.scanner.{key}")


def validate_envelope_for_diff(data: Any, *, label: str = "envelope") -> dict[str, Any]:
    """Validate an Envelope v0 object for baseline diff / trend consumption."""
    errors = validate_envelope(data)
    if errors:
        joined = "; ".join(errors[:5])
        suffix = f" (+{len(errors) - 5} more)" if len(errors) > 5 else ""
        raise BaselineError(f"Invalid {label} envelope v0: {joined}{suffix}")
    assert isinstance(data, dict)
    _validate_identity_controls(data)
    return data


def parse_envelope_text(raw_text: str, *, label: str = "envelope") -> dict[str, Any]:
    """Parse strict RFC 8259 JSON and validate it as a frozen Envelope v0 document."""
    try:
        data = strict_json_loads(raw_text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise BaselineError(f"Invalid {label} JSON: {exc}") from exc
    return validate_envelope_for_diff(data, label=label)


def _representative_sort_key(finding: dict[str, Any]) -> tuple[int, int, str]:
    """Rank duplicate findings sharing a ``finding_id`` deterministically."""
    severity_rank = _SEVERITY_RANK.get(finding.get("severity", "info"), 0)
    confidence_rank = _CONFIDENCE_RANK.get(finding.get("confidence", "low"), 0)
    return (-severity_rank, -confidence_rank, canonical_json(finding))


def _group_by_finding_id(
    envelope: dict[str, Any],
) -> tuple[dict[str, tuple[dict[str, Any], int]], int, int]:
    """Group findings by ``finding_id`` picking a deterministic representative and count.

    Returns ``(grouped, total_count, duplicate_count)`` where ``grouped`` maps
    ``finding_id -> (representative_finding, occurrence_count)``.
    """
    raw_findings = envelope["findings"]
    buckets: dict[str, list[dict[str, Any]]] = {}
    for finding in raw_findings:
        fid = finding["finding_id"]
        buckets.setdefault(fid, []).append(finding)

    grouped: dict[str, tuple[dict[str, Any], int]] = {}
    for fid in sorted(buckets):
        members = buckets[fid]
        winner = min(members, key=_representative_sort_key)
        grouped[fid] = (winner, len(members))

    total = len(raw_findings)
    unique = len(grouped)
    return grouped, total, total - unique


def _empty_severity_counts() -> dict[str, int]:
    return {sev: 0 for sev in VALID_SEVERITIES}


def _count_by_severity(
    finding_ids: list[str] | tuple[str, ...],
    source: dict[str, tuple[dict[str, Any], int]],
) -> dict[str, int]:
    counts = _empty_severity_counts()
    for fid in finding_ids:
        rep, _ = source[fid]
        sev = rep["severity"]
        counts[sev] += 1
    return counts


def _max_scan_time(envelope: dict[str, Any]) -> str | None:
    """Return the deterministic latest canonical UTC ``scan_time`` in a run, or None."""
    best: tuple[datetime, str] | None = None
    for finding in envelope["findings"]:
        raw_ts = finding["timestamps"].get("scan_time")
        if raw_ts is not None:
            canonical = normalize_rfc3339_utc(raw_ts)
            parsed = datetime.fromisoformat(canonical[:-1] + "+00:00").astimezone(
                timezone.utc
            )
            if best is None or parsed > best[0]:
                best = (parsed, canonical)
    if best is None:
        return None
    return best[1]


def diff_envelopes(
    baseline_envelope: dict[str, Any],
    current_envelope: dict[str, Any],
) -> BaselineDiff:
    """Compute a deterministic baseline diff classifying findings as new/fixed/persistent."""
    validated_base = validate_envelope_for_diff(baseline_envelope, label="baseline")
    validated_curr = validate_envelope_for_diff(current_envelope, label="current")

    base_grouped, base_total, base_dups = _group_by_finding_id(validated_base)
    curr_grouped, curr_total, curr_dups = _group_by_finding_id(validated_curr)

    base_ids = set(base_grouped)
    curr_ids = set(curr_grouped)

    new_ids = tuple(sorted(curr_ids - base_ids))
    fixed_ids = tuple(sorted(base_ids - curr_ids))
    persistent_ids = tuple(sorted(base_ids & curr_ids))

    return BaselineDiff(
        baseline_total=base_total,
        baseline_unique=len(base_grouped),
        baseline_duplicates=base_dups,
        current_total=curr_total,
        current_unique=len(curr_grouped),
        current_duplicates=curr_dups,
        new_ids=new_ids,
        fixed_ids=fixed_ids,
        persistent_ids=persistent_ids,
    )


def build_trend_summary(
    envelopes: list[dict[str, Any]],
    *,
    engine_name: str = ENGINE_NAME,
    engine_version: str = __version__,
) -> dict[str, Any]:
    """Build a deterministic Trend Summary v0 record across 1 or more Envelope v0 runs."""
    if not envelopes:
        raise BaselineError("At least one envelope run is required for trend summary")

    validated_runs = [
        validate_envelope_for_diff(env, label=f"run[{idx}]")
        for idx, env in enumerate(envelopes)
    ]

    run_groups: list[tuple[dict[str, tuple[dict[str, Any], int]], int, int]] = [
        _group_by_finding_id(env) for env in validated_runs
    ]

    runs_out: list[dict[str, Any]] = []
    history_by_id: dict[str, list[dict[str, Any]]] = {}
    latest_rep_by_id: dict[str, dict[str, Any]] = {}

    prev_ids: set[str] = set()
    last_new_ids: list[str] = []
    last_fixed_ids: list[str] = []
    last_persistent_ids: list[str] = []

    for run_idx, (env, (grouped, total, dups)) in enumerate(
        zip(validated_runs, run_groups)
    ):
        curr_ids = set(grouped)
        new_ids = sorted(curr_ids - prev_ids)
        fixed_ids = sorted(prev_ids - curr_ids)
        persistent_ids = sorted(prev_ids & curr_ids)

        last_new_ids = new_ids
        last_fixed_ids = fixed_ids
        last_persistent_ids = persistent_ids

        for fid in sorted(grouped):
            rep, count = grouped[fid]
            latest_rep_by_id[fid] = rep
            history_by_id.setdefault(fid, []).append(
                {
                    "confidence": rep["confidence"],
                    "count": count,
                    "run_index": run_idx,
                    "severity": rep["severity"],
                }
            )

        runs_out.append(
            {
                "by_severity": _count_by_severity(sorted(curr_ids), grouped),
                "duplicate_count": dups,
                "engine": {
                    "name": env["engine"]["name"],
                    "version": env["engine"]["version"],
                },
                "fixed_count": len(fixed_ids),
                "new_count": len(new_ids),
                "pack": {
                    "name": env["pack"]["name"],
                    "version": env["pack"]["version"],
                },
                "persistent_count": len(persistent_ids),
                "run_index": run_idx,
                "scan_time": _max_scan_time(env),
                "total_findings": total,
                "unique_findings": len(grouped),
            }
        )
        prev_ids = curr_ids

    if len(run_groups) >= 2:
        base_grouped, base_total, base_dups = run_groups[-2]
    else:
        base_grouped, base_total, base_dups = {}, 0, 0
    curr_grouped, curr_total, curr_dups = run_groups[-1]

    last_new_set = set(last_new_ids)
    last_persistent_set = set(last_persistent_ids)

    findings_out: list[dict[str, Any]] = []
    for fid in sorted(history_by_id):
        hist = history_by_id[fid]
        rep = latest_rep_by_id[fid]
        if fid in last_new_set:
            status = "new"
            lifecycle = "active"
        elif fid in last_persistent_set:
            status = "persistent"
            lifecycle = "active"
        else:
            status = "fixed"
            lifecycle = "resolved"

        findings_out.append(
            {
                "confidence": rep["confidence"],
                "finding_id": fid,
                "first_seen_run_index": hist[0]["run_index"],
                "history": hist,
                "last_seen_run_index": hist[-1]["run_index"],
                "lifecycle": lifecycle,
                "location_path": rep["location"]["path"],
                "rule_id": rep["rule_id"],
                "rule_version": rep["rule_version"],
                "runs_seen": len(hist),
                "scanner_name": rep["scanner"]["name"],
                "severity": rep["severity"],
                "status": status,
            }
        )

    summary = {
        "baseline_duplicate_count": base_dups,
        "baseline_total_findings": base_total,
        "baseline_unique_findings": len(base_grouped),
        "current_duplicate_count": curr_dups,
        "current_total_findings": curr_total,
        "current_unique_findings": len(curr_grouped),
        "fixed_by_severity": _count_by_severity(last_fixed_ids, base_grouped),
        "fixed_count": len(last_fixed_ids),
        "new_by_severity": _count_by_severity(last_new_ids, curr_grouped),
        "new_count": len(last_new_ids),
        "persistent_by_severity": _count_by_severity(last_persistent_ids, curr_grouped),
        "persistent_count": len(last_persistent_ids),
        "run_count": len(validated_runs),
    }

    return {
        "diff": {
            "fixed": last_fixed_ids,
            "new": last_new_ids,
            "persistent": last_persistent_ids,
        },
        "engine": {
            "name": engine_name,
            "version": engine_version,
        },
        "findings": findings_out,
        "runs": runs_out,
        "summary": summary,
        "trend_schema_version": TREND_SCHEMA_VERSION,
    }


def serialize_trend_summary(summary: dict[str, Any]) -> str:
    """Serialize a trend summary deterministically: sorted keys, 2-space indent, LF, newline."""
    return (
        json.dumps(
            summary,
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).replace("\r\n", "\n")


def _trend_schema_path() -> Path:
    """Locate the trend-summary-v0 JSON schema in wheel or source checkout."""
    try:
        pkg_schema = (
            importlib.resources.files("findings_normalizer")
            / "schemas"
            / TREND_SCHEMA_FILENAME
        )
        if pkg_schema.is_file():
            return Path(str(pkg_schema))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_schema = (
        Path(__file__).resolve().parents[2] / "schemas" / TREND_SCHEMA_FILENAME
    )
    if repo_schema.is_file():
        return repo_schema

    raise FileNotFoundError(f"Could not locate trend schema {TREND_SCHEMA_FILENAME}")


def load_trend_v0_schema() -> dict[str, Any]:
    """Load the Draft 2020-12 trend summary v0 schema."""
    return strict_json_loads(_trend_schema_path().read_text(encoding="utf-8"))


def _build_trend_format_checker() -> FormatChecker:
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not _RFC3339_UTC_STRICT_RE.match(value):
            raise ValueError(f"Invalid strict RFC 3339 UTC timestamp: {value!r}")
        normalize_rfc3339_utc(value)
        return True

    return checker


def validate_trend_summary(
    data: Any,
    schema: dict[str, Any] | None = None,
) -> list[str]:
    """Validate a trend summary object against trend-summary-v0.schema.json."""
    resolved_schema = schema if schema is not None else load_trend_v0_schema()
    validator = Draft202012Validator(
        resolved_schema, format_checker=_build_trend_format_checker()
    )
    errors: list[str] = []
    for err in validator.iter_errors(data):
        json_path = ".".join(str(part) for part in err.absolute_path) or "$"
        errors.append(f"{json_path}: {err.message}")

    if isinstance(data, dict):
        diff = data.get("diff")
        if isinstance(diff, dict):
            for bucket in ("new", "fixed", "persistent"):
                entries = diff.get(bucket)
                if isinstance(entries, list):
                    for idx, fid in enumerate(entries):
                        if isinstance(fid, str) and not _HEX64_STRICT_RE.match(fid):
                            errors.append(
                                f"diff.{bucket}.{idx}: must be 64 lowercase hex characters"
                            )
        findings = data.get("findings")
        if isinstance(findings, list):
            for idx, entry in enumerate(findings):
                if isinstance(entry, dict):
                    fid = entry.get("finding_id")
                    if isinstance(fid, str) and not _HEX64_STRICT_RE.match(fid):
                        errors.append(
                            f"findings.{idx}.finding_id: must be 64 lowercase hex characters"
                        )
        runs = data.get("runs")
        summary = data.get("summary")
        if isinstance(runs, list):
            for idx, run in enumerate(runs):
                if isinstance(run, dict):
                    ts = run.get("scan_time")
                    if isinstance(ts, str) and not _RFC3339_UTC_STRICT_RE.match(ts):
                        errors.append(
                            f"runs.{idx}.scan_time: must be strict ASCII RFC 3339 UTC"
                        )
            if isinstance(summary, dict) and isinstance(summary.get("run_count"), int):
                if not isinstance(summary["run_count"], bool) and (
                    summary["run_count"] != len(runs)
                ):
                    errors.append(
                        f"summary.run_count: expected {len(runs)} to match len(runs), "
                        f"got {summary['run_count']}"
                    )

        if isinstance(diff, dict) and isinstance(summary, dict):
            bucket_sets: dict[str, set[str]] = {}
            for bucket in ("new", "fixed", "persistent"):
                entries = diff.get(bucket)
                if isinstance(entries, list) and all(
                    isinstance(item, str) for item in entries
                ):
                    seen_set = set(entries)
                    if len(seen_set) != len(entries):
                        errors.append(f"diff.{bucket}: duplicate finding_id entries")
                    bucket_sets[bucket] = seen_set
                    expected_count = summary.get(f"{bucket}_count")
                    if (
                        isinstance(expected_count, int)
                        and not isinstance(expected_count, bool)
                        and expected_count != len(entries)
                    ):
                        errors.append(
                            f"summary.{bucket}_count: expected {len(entries)} to match "
                            f"len(diff.{bucket}), got {expected_count}"
                        )
            for left, right in (
                ("new", "fixed"),
                ("new", "persistent"),
                ("fixed", "persistent"),
            ):
                if left in bucket_sets and right in bucket_sets:
                    overlap = sorted(bucket_sets[left] & bucket_sets[right])
                    if overlap:
                        errors.append(
                            f"diff.{left}/diff.{right}: buckets must be disjoint "
                            f"(overlap: {overlap[0]})"
                        )

        if isinstance(findings, list):
            run_count = len(runs) if isinstance(runs, list) else None
            for idx, entry in enumerate(findings):
                if not isinstance(entry, dict):
                    continue
                first_seen = entry.get("first_seen_run_index")
                last_seen = entry.get("last_seen_run_index")
                runs_seen = entry.get("runs_seen")
                history = entry.get("history")
                if (
                    isinstance(first_seen, int)
                    and not isinstance(first_seen, bool)
                    and isinstance(last_seen, int)
                    and not isinstance(last_seen, bool)
                    and first_seen > last_seen
                ):
                    errors.append(
                        f"findings.{idx}.first_seen_run_index: "
                        f"must be <= last_seen_run_index ({first_seen} > {last_seen})"
                    )
                if isinstance(history, list):
                    if (
                        isinstance(runs_seen, int)
                        and not isinstance(runs_seen, bool)
                        and runs_seen != len(history)
                    ):
                        errors.append(
                            f"findings.{idx}.runs_seen: expected {len(history)} to match "
                            f"len(history), got {runs_seen}"
                        )
                    prev_idx: int | None = None
                    hist_indices: list[int] = []
                    for h_idx, h_entry in enumerate(history):
                        if not isinstance(h_entry, dict):
                            continue
                        r_idx = h_entry.get("run_index")
                        if not isinstance(r_idx, int) or isinstance(r_idx, bool):
                            continue
                        if prev_idx is not None and r_idx <= prev_idx:
                            errors.append(
                                f"findings.{idx}.history.{h_idx}.run_index: "
                                "must be strictly increasing"
                            )
                        if run_count is not None and r_idx >= run_count:
                            errors.append(
                                f"findings.{idx}.history.{h_idx}.run_index: "
                                f"out of range for {run_count} runs ({r_idx})"
                            )
                        prev_idx = r_idx
                        hist_indices.append(r_idx)
                    if hist_indices:
                        if (
                            isinstance(first_seen, int)
                            and not isinstance(first_seen, bool)
                            and first_seen != hist_indices[0]
                        ):
                            errors.append(
                                f"findings.{idx}.first_seen_run_index: "
                                f"expected {hist_indices[0]}, got {first_seen}"
                            )
                        if (
                            isinstance(last_seen, int)
                            and not isinstance(last_seen, bool)
                            and last_seen != hist_indices[-1]
                        ):
                            errors.append(
                                f"findings.{idx}.last_seen_run_index: "
                                f"expected {hist_indices[-1]}, got {last_seen}"
                            )

    return sorted(errors)
