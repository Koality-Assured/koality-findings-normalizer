# Within-Run Deduplication (Slice 3)

`koality-findings-normalizer` performs deterministic, **within-run** deduplication when `--dedupe` is enabled. Cross-scanner deduplication is strictly **off** in envelope v0.

## Dedupe Key

Two findings are considered duplicates if and only if all five components match:

```text
(scanner.name, rule_id, rule_version, canonical_json(normalized_location), evidence_hash)
```

This matches the canonical `finding_id` identity tuple. Fields outside the key (`timestamps`, `ext_*`, `scanner.version`, `message`, `severity`, `confidence`, `fingerprint`) do not prevent identical findings from collapsing.

## Path and Line Normalization Rules

1. **URI and separator normalization**: `location.path` passes through `normalize_path()` — strips `file://` URIs, percent-decodes safely, converts Windows backslashes (`\`) to POSIX forward slashes (`/`), collapses redundant slashes (`//`) and `.` / internal `..` segments, and rejects null bytes, UNC/network paths, non-`file` URI schemes, and `..` traversal escaping root.
2. **Repository root stripping**: When `--repo-root <abs-path>` is provided, absolute paths under that root are stripped to relative POSIX paths. Paths escaping `--repo-root` are rejected with exit code `3`.
3. **OCI image targets (Trivy and Grype)**: When `scanner.name` is `"trivy"` or `"grype"`, validated OCI image references (e.g., `alpine:3.19 (alpine 3.19.1)`, `localhost:5000/org/app:1.2.3`, `python:3.11-slim (debian 12.5)`, `app:latest`) checked via `_is_safe_oci_image_ref()` are preserved verbatim and skip filesystem path normalization and symlink resolution. Invalid URI schemes, percent-encoding, null bytes, and `..` segments are still rejected.
4. **Symlink resolution (off by default)**: Untrusted scan reports must never trigger host filesystem probes. `resolve_symlinks` defaults to `False` in `dedupe.py` and is not turned on automatically by the CLI. Callers opting into `resolve_symlinks=True` programmatically must supply an explicit absolute `repo_root`; targets resolving outside `repo_root` are rejected.
5. **Line offsets**: `start_line`, `start_column`, and `end_line` are kept as exact positive integers. Line offsets are never fuzzy-matched, bucketed, or rounded, and a missing offset (`None`) never merges with an explicit line number (e.g., `1`).
6. **Package and endpoint coordinates**: `purl`, `method`, and `endpoint` are preserved verbatim when present so distinct dependencies or HTTP routes in the same file never collapse.

## Deterministic Survivor Selection

When multiple findings share a dedupe key, candidates are ranked in this fixed order (input order never affects the result):

1. Highest `severity` (`critical` > `high` > `medium` > `low` > `info`).
2. Highest `confidence` (`high` > `medium` > `low`).
3. Lexicographically smallest `canonical_json(finding)`.

If the winning finding lacks a non-empty `message` or `fingerprint` while a dropped duplicate in the same group provides one, the lexicographically smallest non-empty value is backfilled deterministically. Backfilling never modifies `finding_id` because `message` and `fingerprint` are excluded from `finding_id` hashing.

**Survivor normalization invariant**: When the winning finding's `location.path` differed from the normalized path (for example `src\app.py` or `file:///workspace/src/app.py` normalized to `src/app.py`), the survivor's `location.path` is updated to the normalized path and its `finding_id` is recomputed from the normalized location so both fields remain consistent.

## Extension Metadata and Idempotence

When `--dedupe` runs, two additive top-level fields (matching `^ext_[a-z0-9]+_[a-z0-9_]+$`) are recorded in the envelope:

- `ext_normalizer_dedupe_input_count` (integer): total findings before dedupe.
- `ext_normalizer_dedupe_removed` (integer): number of duplicate findings collapsed.

A concise summary (`dedupe: input=<N> removed=<R> kept=<K>`) is printed to `stderr` so JSON `stdout` stays valid and parseable.

**Idempotence guarantee**: Running `dedupe_envelope()` on an already-deduped envelope finds `removed == 0` and preserves existing `ext_normalizer_dedupe_input_count` and `ext_normalizer_dedupe_removed` keys when both are already stamped, making the rerun a byte-identical no-op. `dedupe_envelope_with_stats()` still reports `stats.removed == 0`.

## False-Merge Guard List

The following pairs **must never merge** at v0:

| Case | Why it stays separate |
| --- | --- |
| Same file, different `start_line` / `start_column` / `end_line` | Two occurrences of the same rule on different lines represent distinct defects. |
| Same scanner, same rule, same file, different `evidence_hash` | Snippet or evidence content changed; collapsing hides a distinct code site or payload. |
| Same scanner, same rule, same location, different `rule_version` (including `"1.0"` vs `null`) | Rule revisions can change semantics or scope. |
| Different `scanner.name`, same `rule_id`, location, and `evidence_hash` | Cross-scanner dedupe is strictly off at v0 until false-merge rates are measured (DefectDojo cross-tool caution). |
| Same `scanner.name`, same location and `evidence_hash`, different `rule_id` | Distinct rules can report different vulnerability classes on the same line. |
| Same `path` and rule, different `purl` (dependency findings) | Two vulnerable packages or versions referenced from one manifest are distinct findings. |
| Same `path` and rule, different `method` or `endpoint` (endpoint findings) | Distinct HTTP routes discovered in one controller file are distinct findings. |
| Missing `start_line` vs explicit `start_line: 1` | Absence of line information is not equivalent to line 1. |
| Two files sharing a basename in different directories (`a/app.py` vs `b/app.py`) | Full normalized relative path is part of the key, never basename alone. |
