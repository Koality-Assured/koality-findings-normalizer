<div align="center">

![Koality Findings Normalizer Banner](assets/koality-findings-normalizer-banner.svg)

# Koality Findings Normalizer

<p align="center">
  <img src="assets/koality-findings-normalizer-logo.svg" alt="Koality Findings Normalizer Logo" width="128" height="128" />
</p>

**Deterministic findings envelope, dedupe, and CI gate for security scanners.**

[![CI](https://github.com/Koality-Assured/koality-findings-normalizer/actions/workflows/ci.yml/badge.svg)](https://github.com/Koality-Assured/koality-findings-normalizer/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python >=3.11](https://img.shields.io/badge/python-%3E%3D3.11-blue.svg)](pyproject.toml)
[![Domain: Scanner](https://img.shields.io/badge/domain-scanner-blueviolet.svg)](https://github.com/Koality-Assured/koality-findings-normalizer)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-yellow.svg)](https://conventionalcommits.org)

</div>

---

## Status: Slices 0–3 Complete (All Six Dialects + Envelope v0 + Dedupe)

This repository implements **Slice 0**, **Slice 1**, **Slice 2**, and **Slice 3** of `koality-findings-normalizer` (all six dialects ingested into one deterministic, deduped envelope v0):

- **Frozen findings envelope v0 schema** at [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (JSON Schema Draft 2020-12), including explicit `end_line >= start_line` validation.
- **Versioned dialect parsing packs** under [`packs/`](packs/) (bundled into wheels via Hatchling `force-include`), keeping severity and confidence translation tables in pack data files separate from the engine:
  - `semgrep` (`--in semgrep`, Semgrep `--json`)
  - `trivy` (`--in trivy`, Trivy `--format json` `Vulnerabilities` with `purl` and `Misconfigurations` with `CauseMetadata` lines/snippets; non-line-addressed dependency findings omit `start_line`)
  - `checkov` (`--in checkov`, Checkov `--output json` single dict or list of `check_type` dicts)
  - `grype` (`--in grype`, Grype `-o json` schema v16 `matches` with package `purl` in `location.purl`; `ignoredMatches` validated and excluded; non-line-addressed dependency findings omit `start_line`)
  - `noir` (`--in noir`, OWASP Noir `-f json` `endpoints` with `location.method`/`location.endpoint` and optional `passive_results`; missing endpoint severity defaults to `info` with confidence `low`, never invented)
  - Documented per-cell source citations live in [`packs/README.md`](packs/README.md).
- **SARIF 2.1.0 parser** handling multi-`run` files, `tool.extensions[].rules[]`, `ruleIndex` lookups (skipped when an explicit `ruleId`/`rule.id` disagrees), strict string-only `partialFingerprints` passthrough, primary-location selection (`locations[0]` only), and safe absolute-to-relative URI/path normalization (`file://`, `uriBaseId` / `%SRCROOT%`, Windows backslashes, absolute `--repo-root` stripping, UNC/network path rejection, null-byte rejection before and after percent-decoding, and `../` traversal rejection on both `artifactLocation.uri` and `logicalLocations`).
- **Within-run deterministic deduplication (`--dedupe`) and multi-input merge**: repeatable `--in <dialect> <file>` pairs merge SARIF, Semgrep, Trivy, Checkov, Grype, and Noir reports into a single schema-valid envelope v0 JSON. Exact within-run duplicates collapse on `(scanner.name, rule_id, rule_version, normalized location, evidence_hash)` with cross-scanner dedupe strictly **off** at v0. Documented normalization rules, survivor selection, and false-merge guards live in [`docs/dedupe.md`](docs/dedupe.md).
- **Strict RFC 8259 JSON & schema hardening**: rejects `NaN`, `Infinity`, `-Infinity`, non-finite floats (e.g. `1e309`), duplicate object keys, lone UTF-16 surrogates, trailing `\n`/`\r` on `finding_id`, `evidence_hash`, `timestamps.*`, and `ext_*` keys, and excessive nesting depth (`> 128` / `RecursionError`) with exit code `3`.
- **Deterministic serialization & IDs**: sorted keys, 2-space indent, raw UTF-8 LF binary stdout (safe on Windows `cp1252`), trailing newline, fully deterministic finding sort order with canonical JSON tie-breaking, and stable SHA-256 `finding_id` / `evidence_hash` values.
- **`koality-normalizer` CLI** (named to avoid collision with `charset-normalizer`'s `normalizer` script) for converting SARIF 2.1.0, Semgrep, Trivy, Checkov, Grype, and OWASP Noir outputs into envelope v0 JSON and validating envelopes (`koality-normalizer validate <file>`).
- **No LLM calls and no network calls** in the scan/ingest path.

Capabilities planned for later slices (Slice 4 baseline diffs, Slice 5 CI gate mode, Slice 6 GHCR packaging) are **not implemented yet** — see [Roadmap](#roadmap) below.

## Install

Requires Python 3.11+.

```bash
git clone https://github.com/Koality-Assured/koality-findings-normalizer.git
cd koality-findings-normalizer
python -m pip install -e ".[dev]"
```

## CLI Usage

```bash
# Convert a SARIF 2.1.0 report into deterministic envelope v0 JSON
koality-normalizer --in sarif-2.1.0 scan.sarif --out findings.json

# Strip an absolute repository root prefix from absolute paths / file:// URIs
koality-normalizer --in sarif-2.1.0 scan.sarif --repo-root /workspace --out findings.json

# Stamp an explicit RFC 3339 UTC ingestion timestamp
koality-normalizer --in sarif-2.1.0 scan.sarif --ingested-at 2026-12-28T12:00:00Z --out findings.json

# Read from stdin and write to stdout
cat scan.sarif | koality-normalizer --in sarif-2.1.0 - --out -

# Alternative input flag
koality-normalizer --in sarif-2.1.0 --in-file scan.sarif --out findings.json

# Convert Semgrep, Trivy, Checkov, Grype, or OWASP Noir JSON reports via versioned packs
koality-normalizer --in semgrep semgrep.json --repo-root /workspace --out findings.json
koality-normalizer --in trivy trivy.json --out findings.json
koality-normalizer --in checkov checkov.json --out findings.json
koality-normalizer --in grype grype.json --out findings.json
koality-normalizer --in noir noir.json --repo-root /workspace --out findings.json

# POC combined demo: SARIF + Semgrep + Trivy -> one deduped envelope v0 JSON
koality-normalizer \
  --in sarif-2.1.0 scan.sarif \
  --in semgrep semgrep.json \
  --in trivy trivy.json \
  --repo-root /workspace \
  --dedupe \
  --out combined.json

# Validate any envelope JSON against the frozen v0 schema
koality-normalizer validate combined.json
```

`python -m findings_normalizer.cli` accepts the exact same arguments.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (output written, or envelope passed schema validation) |
| `2` | Usage error (bad CLI args, unsupported dialect, invalid timestamp, missing file) |
| `3` | Malformed or unparseable input (invalid/non-RFC-8259 JSON, excessive nesting, non-SARIF 2.1.0, relative `--repo-root`, UNC/null-byte/`..` traversal, non-string `partialFingerprints`, or schema validation failure) |

## Envelope v0 Contract

Canonical schema: [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (Draft 2020-12).

### Top-Level Fields

| Field | Type | Notes |
| --- | --- | --- |
| `envelope_version` | `"0"` | Frozen schema version constant. |
| `engine` | `{name, version}` | Normalizer engine identity and version. |
| `pack` | `{name, version}` | Versioned parsing pack identity (e.g. `sarif-2.1.0`, `semgrep`, `trivy`, `checkov`, `grype`, `noir`, each `0.1.0`; `multi` when merging multiple `--in` inputs). |
| `findings` | `finding[]` | Deterministically sorted normalized findings. |
| `ext_normalizer_packs` | `{name, version}[]` (optional) | Sorted unique list of contributing dialect packs emitted in multi-input merge mode. |
| `ext_normalizer_dedupe_input_count` | integer (optional) | Total findings entering within-run deduplication when `--dedupe` is enabled. |
| `ext_normalizer_dedupe_removed` | integer (optional) | Duplicate findings collapsed when `--dedupe` is enabled. |
| `ext_<tool>_*` | any (optional) | Additive tool-specific extension fields matching `^ext_[a-z0-9]+_[a-z0-9_]+$` (`<tool>` is lowercase alphanumeric, no hyphens; suffix is non-empty `[a-z0-9_]+`). Other unknown keys are rejected. |

### Finding Fields

| Field | Type | Notes |
| --- | --- | --- |
| `envelope_version` | `"0"` | Frozen schema version constant. |
| `finding_id` | 64-hex SHA-256 | Canonical hash over `(scanner.name, rule_id, rule_version, normalized location, evidence_hash)`. Excludes timestamps, `ext_*`, `scanner.version`, `message`, `severity`, `confidence`, and `fingerprint`. |
| `rule_id` | string | Scanner rule ID, unprefixed. |
| `rule_version` | non-empty string \| null | Declared rule version when present (`minLength: 1`); `null` otherwise. |
| `severity` | enum | `critical \| high \| medium \| low \| info`. |
| `location` | object | Required `path` (normalized POSIX relative path); optional `start_line` (`>=1`), `start_column` (`>=1`), `end_line` (`>=1`), `purl`, `method`, `endpoint`. |
| `evidence_hash` | 64-hex SHA-256 | SHA-256 of cited snippet (`region.snippet.text`, else `contextRegion.snippet.text`), or canonical JSON signature over `(rule_id, location)` only (`message` is excluded so prose edits never churn `finding_id`). Never hashes the full file. |
| `confidence` | enum | `high \| medium \| low`. |
| `scanner` | object | `name`, `version`, `output_dialect`, `dialect_version`. |
| `timestamps` | object | RFC 3339 UTC: optional `scan_time`, required `ingested_at`. |
| `message` | string (optional) | Result message text (or markdown fallback). |
| `severity_raw` | string (optional) | Original scanner severity/level value (including invalid/out-of-range/non-finite/bool `security-severity` when falling back to `info`). |
| `fingerprint` | object (optional) | `partialFingerprints` string-to-string passthrough (non-string keys/values rejected). |
| `ext_<tool>_*` | any (optional) | Additive extension fields matching `^ext_[a-z0-9]+_[a-z0-9_]+$`. Excluded from `finding_id`. |

### Deterministic `ingested_at` & Timestamp Canonicalization

1. `scan_time` is derived from run-level `invocations[].endTimeUtc` or `startTimeUtc` only (`result.provenance.firstDetectionTimeUtc` is not reused as `scan_time` or `ingested_at`).
2. `ingested_at`: if `--ingested-at` is provided, use it; else reuse run-level `scan_time`; else use the UTC epoch sentinel `1970-01-01T00:00:00Z`.
3. Canonicalization: timezone offsets and lowercase `z` convert to UTC with uppercase `Z`. Microsecond precision follows Python `datetime.fromisoformat` (up to 6 digits); trailing fractional zeros are stripped, and `.000000` is omitted.

### SARIF 2.1.0 Mapping Table

- **Severity**: If `properties["security-severity"]` is a finite non-boolean number (or numeric string) in `[0.0, 10.0]`: `>=9.0 -> critical`, `>=7.0 -> high`, `>=4.0 -> medium`, `>0.0 -> low`, `0.0 -> info`. Result-level only overrides rule-level when valid; invalid/out-of-range/non-finite/boolean values do not mask a valid rule-level score or level. Otherwise non-empty/non-whitespace `level` (`error -> high`, `warning -> medium`, `note -> low`, `none -> info`). Absent or unmapped values default to `info`, with the raw declared value (including invalid `security-severity` when no valid score or level applies) preserved in `severity_raw`.
- **Confidence**: `properties["precision"]` (`very-high`/`high -> high`, `medium -> medium`, `low -> low`), else `properties["confidence"]` (`high|medium|low`), else pack default `medium`.

## Development & Checks

```bash
ruff format --check
ruff check
pytest tests
```

## Roadmap

| Slice | Scope | Status |
| --- | --- | --- |
| Slice 0 | Frozen envelope v0 schema, SARIF 2.1.0 ingest, `koality-normalizer` CLI, `validate` subcommand, golden tests | **Implemented** |
| Slice 1 | Semgrep, Trivy, and Checkov JSON dialect packs (`packs/*.json` + documented severity tables) | **Implemented** |
| Slice 2 | Grype (v16) and OWASP Noir JSON dialect packs | **Implemented** |
| Slice 3 | Within-run deterministic dedupe (`--dedupe`), multi-input merge, and false-merge guards ([`docs/dedupe.md`](docs/dedupe.md)) | **Implemented** |
| Slice 4 | Baseline diff (`--baseline`) and trend views | Planned |
| Slice 5 | CI gate mode (`--gate`, exit code `1`) and bounded SARIF 2.1.0 re-emission | Planned |
| Slice 6 | GHCR image release and `--offline` / pinned pack verification | Planned |

## Security

See [SECURITY.md](SECURITY.md). All test fixtures in this repository are synthetic and contain no credentials or real PII.

## License

MIT — see [LICENSE](LICENSE).
