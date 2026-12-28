"""Within-run deterministic deduplication for findings envelope v0.

Cross-scanner deduplication is strictly OFF at v0: two findings emitted by
different scanners (different ``scanner.name``) or different rules (different
``rule_id`` or ``rule_version``) never merge.

Dedupe key:
    (scanner.name, rule_id, rule_version, canonical_json(normalized_location), evidence_hash)

Normalization rules:
- ``location.path`` is normalized through ``normalize_path`` (URI unquoting,
  ``file://`` stripping, Windows backslash conversion, POSIX slash collapsing,
  optional absolute ``repo_root`` stripping, and UNC/null-byte/traversal
  rejection).
- Symlink resolution is **disabled by default** (``resolve_symlinks=False``) so
  untrusted scanner reports never probe the host filesystem. When explicitly
  enabled together with an absolute ``repo_root``, resolved targets must stay
  within ``repo_root``.
- Line offsets (``start_line``, ``start_column``, ``end_line``) remain exact
  integers; distinct lines never collapse and omitted offsets never merge with
  explicit line numbers.
- Dependency/endpoint coordinates (``purl``, ``method``, ``endpoint``) remain
  exact strings when present.

Deterministic survivor selection:
1. Highest ``severity`` (critical > high > medium > low > info).
2. Highest ``confidence`` (high > medium > low).
3. Lexicographically smallest ``canonical_json(finding)``.
If the winning finding omits ``message`` or ``fingerprint`` while another member
of the same duplicate group provides a non-empty value, the lexicographically
smallest non-empty value is backfilled deterministically.

Idempotence:
- ``dedupe_findings`` returns ``(deduped, DedupeStats)`` where re-running on
  already-deduped findings yields ``stats.removed == 0`` and identical order.
- ``dedupe_envelope_with_stats`` preserves existing
  ``ext_normalizer_dedupe_input_count`` and ``ext_normalizer_dedupe_removed``
  when ``stats.removed == 0`` and both fields are already present, making a
  second call to ``dedupe_envelope`` a strictly byte-identical no-op.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from findings_normalizer.parsers.sarif import normalize_path
from findings_normalizer.schema import (
    _LOCATION_HASH_FIELDS,
    build_envelope,
    canonical_json,
)

EXT_DEDUPE_INPUT_COUNT = "ext_normalizer_dedupe_input_count"
EXT_DEDUPE_REMOVED = "ext_normalizer_dedupe_removed"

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


@dataclass(frozen=True)
class DedupeStats:
    """Summary counters produced by a within-run deduplication pass."""

    input_count: int
    removed: int

    @property
    def kept(self) -> int:
        return self.input_count - self.removed


def _resolve_symlink_under_root(rel_path: str, repo_root: str) -> str:
    """Resolve symlinks for ``rel_path`` strictly confined inside ``repo_root``."""
    root_path = Path(repo_root)
    if not root_path.is_absolute():
        raise ValueError(
            f"repo_root must be an absolute path when resolve_symlinks=True: {repo_root!r}"
        )
    resolved_root = root_path.resolve(strict=False)
    resolved_target = (resolved_root / rel_path).resolve(strict=False)
    try:
        confined = resolved_target.relative_to(resolved_root)
    except ValueError as exc:
        raise ValueError(
            f"Symlink target escapes repository root ({repo_root!r}): {rel_path!r}"
        ) from exc
    posix_rel = confined.as_posix()
    if not posix_rel or posix_rel == ".":
        raise ValueError(f"Symlink resolves to repository root itself: {rel_path!r}")
    return posix_rel


def normalize_dedupe_location(
    location: dict[str, Any],
    *,
    repo_root: str | None = None,
    resolve_symlinks: bool = False,
) -> dict[str, Any]:
    """Return the normalized location subset used in the within-run dedupe key."""
    if resolve_symlinks and repo_root is None:
        raise ValueError("resolve_symlinks=True requires an explicit repo_root")

    raw_path = location.get("path")
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("Finding location.path must be a non-empty string")

    norm_path = normalize_path(raw_path, repo_root=repo_root)
    if resolve_symlinks and repo_root is not None:
        norm_path = _resolve_symlink_under_root(norm_path, repo_root)

    normalized: dict[str, Any] = {"path": norm_path}
    for key in _LOCATION_HASH_FIELDS:
        if key == "path":
            continue
        if key in location and location[key] is not None:
            normalized[key] = location[key]
    return normalized


def dedupe_key(
    finding: dict[str, Any],
    *,
    repo_root: str | None = None,
    resolve_symlinks: bool = False,
) -> tuple[str, str, str | None, str, str]:
    """Compute the within-run deduplication key for a single v0 finding.

    Key tuple:
        ``(scanner.name, rule_id, rule_version, canonical_json(normalized_location), evidence_hash)``
    """
    loc = normalize_dedupe_location(
        finding["location"],
        repo_root=repo_root,
        resolve_symlinks=resolve_symlinks,
    )
    return (
        finding["scanner"]["name"],
        finding["rule_id"],
        finding["rule_version"],
        canonical_json(loc),
        finding["evidence_hash"],
    )


def _survivor_sort_key(finding: dict[str, Any]) -> tuple[int, int, str]:
    """Rank duplicate candidates deterministically (lowest tuple wins)."""
    severity_rank = _SEVERITY_RANK.get(finding.get("severity", "info"), 0)
    confidence_rank = _CONFIDENCE_RANK.get(finding.get("confidence", "low"), 0)
    return (-severity_rank, -confidence_rank, canonical_json(finding))


def _select_survivor(group: list[dict[str, Any]]) -> dict[str, Any]:
    """Select the deterministic winning finding from a duplicate collision group."""
    ordered = sorted(group, key=_survivor_sort_key)
    winner = copy.deepcopy(ordered[0])

    if not winner.get("message"):
        messages = sorted(
            msg
            for candidate in ordered[1:]
            if isinstance((msg := candidate.get("message")), str) and msg != ""
        )
        if messages:
            winner["message"] = messages[0]

    winner_fp = winner.get("fingerprint")
    if not isinstance(winner_fp, dict) or not winner_fp:
        fingerprints = [
            candidate["fingerprint"]
            for candidate in ordered[1:]
            if isinstance(candidate.get("fingerprint"), dict)
            and bool(candidate["fingerprint"])
        ]
        if fingerprints:
            fingerprints.sort(key=canonical_json)
            winner["fingerprint"] = copy.deepcopy(fingerprints[0])

    return winner


def _sort_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Reuse canonical envelope finding ordering for deterministic output."""
    return build_envelope(
        pack_name="_sort",
        pack_version="0",
        findings=findings,
    )["findings"]


def dedupe_findings(
    findings: list[dict[str, Any]],
    *,
    repo_root: str | None = None,
    resolve_symlinks: bool = False,
) -> tuple[list[dict[str, Any]], DedupeStats]:
    """Collapse exact within-run duplicate findings deterministically."""
    groups: dict[tuple[str, str, str | None, str, str], list[dict[str, Any]]] = {}
    for finding in findings:
        key = dedupe_key(
            finding,
            repo_root=repo_root,
            resolve_symlinks=resolve_symlinks,
        )
        groups.setdefault(key, []).append(finding)

    survivors = [_select_survivor(group) for group in groups.values()]
    sorted_survivors = _sort_findings(survivors)
    stats = DedupeStats(
        input_count=len(findings),
        removed=len(findings) - len(sorted_survivors),
    )
    return sorted_survivors, stats


def dedupe_envelope_with_stats(
    envelope: dict[str, Any],
    *,
    repo_root: str | None = None,
    resolve_symlinks: bool = False,
) -> tuple[dict[str, Any], DedupeStats]:
    """Return a deduplicated copy of a v0 envelope along with dedupe counters.

    Preserves existing ``ext_normalizer_dedupe_input_count`` and
    ``ext_normalizer_dedupe_removed`` when ``stats.removed == 0`` and both keys
    are already present so repeated dedupe runs are byte-identical no-ops.
    """
    raw_findings = envelope.get("findings")
    if not isinstance(raw_findings, list):
        raise ValueError("Envelope 'findings' field must be a list")

    deduped, stats = dedupe_findings(
        raw_findings,
        repo_root=repo_root,
        resolve_symlinks=resolve_symlinks,
    )

    result = copy.deepcopy(envelope)
    result["findings"] = deduped

    already_stamped = EXT_DEDUPE_INPUT_COUNT in result and EXT_DEDUPE_REMOVED in result
    if not (stats.removed == 0 and already_stamped):
        result[EXT_DEDUPE_INPUT_COUNT] = stats.input_count
        result[EXT_DEDUPE_REMOVED] = stats.removed

    return result, stats


def dedupe_envelope(
    envelope: dict[str, Any],
    *,
    repo_root: str | None = None,
    resolve_symlinks: bool = False,
) -> dict[str, Any]:
    """Return a deduplicated copy of a v0 envelope."""
    result, _ = dedupe_envelope_with_stats(
        envelope,
        repo_root=repo_root,
        resolve_symlinks=resolve_symlinks,
    )
    return result
