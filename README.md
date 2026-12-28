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

## Status: Slice 0 (Envelope v0 + SARIF 2.1.0 Ingest)

This repository implements **Slice 0** of `koality-findings-normalizer`:

- **Frozen findings envelope v0 schema** at [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (JSON Schema Draft 2020-12).
- **SARIF 2.1.0 parser** handling multi-`run` files, `tool.extensions[].rules[]`, `ruleIndex` lookups, `partialFingerprints` passthrough, primary-location selection (`locations[0]` only), and safe absolute-to-relative URI/path normalization (`file://`, `uriBaseId` / `%SRCROOT%`, Windows backslashes, `--repo-root` stripping, and `../` traversal rejection).
- **Deterministic serialization & IDs**: sorted keys, 2-space indent, LF line endings, trailing newline, deterministic finding sort order, and stable SHA-256 `finding_id` / `evidence_hash` values.
- **`normalizer` CLI** for converting SARIF 2.1.0 into envelope v0 JSON and validating envelopes (`normalizer validate <file>`).
- **No LLM calls and no network calls** in the scan/ingest path.

Capabilities planned for later slices (dedupe, additional dialects, baseline diffs, CI gate mode, GHCR packaging) are **not implemented yet** — see [Roadmap](#roadmap) below.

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
normalizer --in sarif-2.1.0 scan.sarif --out findings.json

# Strip a repository root prefix from absolute paths / file:// URIs
normalizer --in sarif-2.1.0 scan.sarif --repo-root /workspace --out findings.json

# Stamp an explicit RFC 3339 UTC ingestion timestamp
normalizer --in sarif-2.1.0 scan.sarif --ingested-at 2026-12-28T12:00:00Z --out findings.json

# Read from stdin and write to stdout
cat scan.sarif | normalizer --in sarif-2.1.0 - --out -

# Alternative input flag
normalizer --in sarif-2.1.0 --in-file scan.sarif --out findings.json

# Validate any envelope JSON against the frozen v0 schema
normalizer validate findings.json
```

> **Note:** If `charset-normalizer` is installed in the same Python environment and shadows the `normalizer` console script on `PATH`, invoke `python -m findings_normalizer.cli` with the same arguments.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (output written, or envelope passed schema validation) |
| `2` | Usage error (bad CLI args, unsupported dialect, invalid timestamp, missing file) |
| `3` | Malformed or unparseable input (invalid JSON, non-SARIF 2.1.0, escaping path traversal, or schema validation failure) |

## Envelope v0 Contract

Canonical schema: [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (Draft 2020-12).

### Top-Level Fields

| Field | Type | Notes |
| --- | --- | --- |
| `envelope_version` | `"0"` | Frozen schema version constant. |
| `engine` | `{name, version}` | Normalizer engine identity and version. |
| `pack` | `{name, version}` | Versioned parsing pack identity (`sarif-2.1.0`, `0.1.0`). |
| `findings` | `finding[]` | Deterministically sorted normalized findings. |
| `ext_<tool>_*` | any (optional) | Additive tool-specific extension fields matching `^ext_[a-z0-9]+_`. Other unknown keys are rejected. |

### Finding Fields

| Field | Type | Notes |
| --- | --- | --- |
| `envelope_version` | `"0"` | Frozen schema version constant. |
| `finding_id` | 64-hex SHA-256 | Canonical hash over `(scanner.name, rule_id, rule_version, normalized location, evidence_hash)`. Excludes timestamps, `ext_*`, `scanner.version`, `message`, `severity`, `confidence`, and `fingerprint`. |
| `rule_id` | string | Scanner rule ID, unprefixed. |
| `rule_version` | string \| null | Declared rule version when present; `null` otherwise. |
| `severity` | enum | `critical \| high \| medium \| low \| info`. |
| `location` | object | `path` (normalized POSIX relative path), `start_line`, optional `start_column`, `end_line`, `purl`, `method`, `endpoint`. |
| `evidence_hash` | 64-hex SHA-256 | SHA-256 of cited snippet (`region.snippet.text`, else `contextRegion.snippet.text`), or deterministic signature over `(rule_id, location, message)`. Never hashes the full file. |
| `confidence` | enum | `high \| medium \| low`. |
| `scanner` | object | `name`, `version`, `output_dialect`, `dialect_version`. |
| `timestamps` | object | RFC 3339 UTC: optional `scan_time`, required `ingested_at`. |
| `message` | string (optional) | Result message text (or markdown fallback). |
| `severity_raw` | string (optional) | Original scanner severity/level value when declared. |
| `fingerprint` | object (optional) | `partialFingerprints` string-to-string passthrough. |
| `ext_<tool>_*` | any (optional) | Additive extension fields matching `^ext_[a-z0-9]+_`. Excluded from `finding_id`. |

### Deterministic `ingested_at` Resolution

1. If `--ingested-at` is provided, normalize it to RFC 3339 UTC (`...Z`) and use it.
2. Else if `scan_time` is declared on the finding or run invocation, reuse `scan_time`.
3. Else use the UTC epoch sentinel `1970-01-01T00:00:00Z`.

### SARIF 2.1.0 Mapping Table

- **Severity**: If `properties["security-severity"]` is a number in `[0.0, 10.0]`: `>=9.0 -> critical`, `>=7.0 -> high`, `>=4.0 -> medium`, `>0.0 -> low`, `0.0 -> info`. Otherwise `level` (`error -> high`, `warning -> medium`, `note -> low`, `none -> info`). Absent or unmapped values default to `info` with the raw value preserved in `severity_raw`.
- **Confidence**: `properties["precision"]` (`very-high`/`high -> high`, `medium -> medium`, `low -> low`), else `properties["confidence"]` (`high|medium|low`), else pack default `medium`.

## Development & Checks

```bash
ruff format --check
ruff check
pytest tests
```

## Roadmap (Not Yet Implemented)

| Slice | Scope | Status |
| --- | --- | --- |
| Slice 0 | Frozen envelope v0 schema, SARIF 2.1.0 ingest, `normalizer` CLI, `validate` subcommand, golden tests | **Implemented** |
| Slice 1 | Semgrep, Trivy, and Checkov JSON dialect packs | Planned |
| Slice 2 | Grype (v16) and OWASP Noir JSON dialect packs | Planned |
| Slice 3 | Within-run deterministic dedupe (`--dedupe`) and false-merge guards | Planned |
| Slice 4 | Baseline diff (`--baseline`) and trend views | Planned |
| Slice 5 | CI gate mode (`--gate`, exit code `1`) and bounded SARIF 2.1.0 re-emission | Planned |
| Slice 6 | GHCR image release and `--offline` / pinned pack verification | Planned |

## Security

See [SECURITY.md](SECURITY.md). All test fixtures in this repository are synthetic and contain no credentials or real PII.

## License

MIT — see [LICENSE](LICENSE).
