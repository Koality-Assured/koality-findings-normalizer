# Baseline Diff and Trend Views (Slice 4)

`koality-findings-normalizer` diffs current normalized findings against a stored Envelope v0 baseline and emits deterministic trend summaries keyed on `finding_id`. The frozen Envelope v0 schema (`schemas/findings-envelope-v0.schema.json`) is unchanged.

## CLI Interface

### Normalize + Baseline Diff

```bash
koality-normalizer --in sarif-2.1.0 scan.sarif \
  --baseline baseline.json \
  --out findings.json \
  --trend-out trend.json
```

- `--baseline <findings.json>`: Stored Envelope v0 file to diff against (`-` allowed only when stdin is not already consumed by `--in`).
- `--trend-out <trend.json>`: Optional path for the standalone Trend Summary v0 JSON (`-` allowed only when `--out` is not stdout). Requires `--baseline`.
- When `--dedupe` is also passed, deduplication runs **first** on the current run, and the baseline diff compares `baseline` against the deduplicated current envelope.
- A concise summary is printed to `stderr` so JSON `stdout` remains clean:
  ```text
  baseline: new=<N> fixed=<F> persistent=<P> (baseline_dups=<BD> current_dups=<CD>)
  ```

### Multi-Run Trend Summary

```bash
koality-normalizer trend run1.json run2.json run3.json --out trend.json
```

- Accepts one or more chronological Envelope v0 JSON files (stdin `-` may be used at most once).
- Emits a deterministic Trend Summary v0 JSON document conforming to `schemas/trend-summary-v0.schema.json` (sorted keys, 2-space indent, UTF-8 LF, trailing newline).

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (normalized envelope / trend summary written) |
| `2` | Usage error (missing file, bad flags, `--trend-out` without `--baseline`, stdin/stdout conflict) |
| `3` | Malformed, unsafe, or invalid input (bad JSON, RFC 8259 violation, depth > 128, oversized integer, invalid Envelope v0 schema, control characters, symlink/junction/reparse point, non-regular file, oversized file) |

## Classification and Duplicate Handling

Classification compares unique `finding_id` sets (64 lowercase hex SHA-256 characters):

- **`new`**: present in the current run, absent in the baseline (immediately preceding run).
- **`fixed`**: present in the baseline (immediately preceding run), absent in the current run.
- **`persistent`**: present in both the baseline and current run.

When an input envelope was not deduplicated and contains multiple findings sharing a `finding_id`:

- All occurrences collapse under that single `finding_id` for `new` / `fixed` / `persistent` classification.
- Duplicate counts are recorded explicitly (`baseline_duplicates` / `current_duplicates` in `ext_normalizer_baseline_diff`, and `duplicate_count` plus `history[].count` in trend summaries).
- A deterministic representative is selected per `finding_id` using the same ranking as Slice 3 dedupe: highest `severity`, highest `confidence`, then lexicographically smallest `canonical_json(finding)`.

For multi-run trend summaries (`run_count >= 3`), `diff` and `summary` compare `run[N-2]` → `run[N-1]`, while `findings[]` records every unique `finding_id` seen across all runs with `first_seen_run_index`, `last_seen_run_index`, `runs_seen`, `lifecycle` (`active` | `resolved`), and per-run `history`.

## Output Formats

### Envelope v0 Extension: `ext_normalizer_baseline_diff`

When `--baseline` is passed during normalization, an additive top-level field matching `^ext_[a-z0-9]+_[a-z0-9_]+$` is added to the emitted Envelope v0 document (zero host paths or wall-clock times):

```json
"ext_normalizer_baseline_diff": {
  "counts": {
    "baseline_duplicates": 0,
    "baseline_total": 3,
    "baseline_unique": 3,
    "current_duplicates": 0,
    "current_total": 3,
    "current_unique": 3,
    "fixed": 1,
    "new": 1,
    "persistent": 2
  },
  "fixed": ["<64-hex finding_id>"],
  "new": ["<64-hex finding_id>"],
  "persistent": ["<64-hex finding_id>", "<64-hex finding_id>"],
  "schema_version": "0"
}
```

### Trend Summary v0 (`schemas/trend-summary-v0.schema.json`)

Top-level fields (`additionalProperties: false`):

- `trend_schema_version`: `"0"`.
- `engine`: `{name, version}`.
- `summary`: run count, baseline/current total/unique/duplicate counts, `new_count`, `fixed_count`, `persistent_count`, and per-severity count maps.
- `diff`: sorted `finding_id` lists `{new, fixed, persistent}` for the final pair.
- `runs`: chronological per-run summaries with `run_index`, `engine`, `pack`, `total_findings`, `unique_findings`, `duplicate_count`, `by_severity`, `new_count`, `fixed_count`, `persistent_count`, and deterministic `scan_time` (max RFC 3339 UTC timestamp across run findings, or `null`).
- `findings`: array sorted by `finding_id` with `status`, `lifecycle`, `scanner_name`, `rule_id`, `rule_version`, `location_path`, `severity`, `confidence`, `first_seen_run_index`, `last_seen_run_index`, `runs_seen`, and `history`.

## Safe File Reading

All file reads in `koality-normalizer` go through `findings_normalizer.safe_io`:

- Control-character validation runs before any stripping or filesystem call.
- Non-collapsed ancestor and leaf `os.lstat` checks reject symlinks, Windows junctions, and reparse points.
- Files are opened once via `os.open` (`O_RDONLY`, plus `O_NOFOLLOW`, `O_BINARY`, and `O_NONBLOCK` when supported) and verified via `os.fstat` (regular file, no reparse point, matching `st_dev`/`st_ino`).
- Reads are chunked from that single descriptor and hard-capped at 64 MiB (`DEFAULT_MAX_FILE_BYTES`).
