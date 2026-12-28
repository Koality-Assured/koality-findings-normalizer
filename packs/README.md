# Versioned Dialect Parsing Packs

Severity and confidence mappings live in versioned JSON data files in this directory rather than in engine Python code. Each pack carries its own `version` (semver) independent of the engine version and is stamped into the envelope's `pack` object (`{name, version}`).

All packs preserve the scanner's raw value in `severity_raw` whenever declared. Missing, empty, or unmapped severity values default to `info` (never invented).

## Pack Inventory

| Pack file | CLI `--in` | `output_dialect` | Pack version | Default `dialect_version` | Default confidence |
| --- | --- | --- | --- | --- | --- |
| [`semgrep.json`](semgrep.json) | `semgrep` | `semgrep-json` | `0.1.0` | `1` | `medium` |
| [`trivy.json`](trivy.json) | `trivy` | `trivy-json` | `0.1.0` | `unknown` | `medium` |
| [`checkov.json`](checkov.json) | `checkov` | `checkov-json` | `0.1.0` | `unknown` | `medium` |

## Severity Mapping Tables (with Per-Cell Source Citations)

### Semgrep (`semgrep.json`)

Source fields: `results[].extra.severity` (case-insensitive lookup via uppercase key).

| Raw value | Mapped severity | Rationale | Source citation |
| --- | --- | --- | --- |
| `CRITICAL` | `critical` | Direct match (modern Semgrep severity tier). | [Semgrep Rule Syntax](https://semgrep.dev/docs/writing-rules/rule-syntax); [`semgrep_output_v1.atd`](https://github.com/semgrep/semgrep-interfaces/blob/main/semgrep_output_v1.atd) |
| `HIGH` | `high` | Direct match (modern Semgrep severity tier). | [Semgrep Rule Syntax](https://semgrep.dev/docs/writing-rules/rule-syntax); [`semgrep_output_v1.atd`](https://github.com/semgrep/semgrep-interfaces/blob/main/semgrep_output_v1.atd) |
| `MEDIUM` | `medium` | Direct match (modern Semgrep severity tier). | [Semgrep Rule Syntax](https://semgrep.dev/docs/writing-rules/rule-syntax); [`semgrep_output_v1.atd`](https://github.com/semgrep/semgrep-interfaces/blob/main/semgrep_output_v1.atd) |
| `LOW` | `low` | Direct match (modern Semgrep severity tier). | [Semgrep Rule Syntax](https://semgrep.dev/docs/writing-rules/rule-syntax); [`semgrep_output_v1.atd`](https://github.com/semgrep/semgrep-interfaces/blob/main/semgrep_output_v1.atd) |
| `ERROR` | `high` | Legacy Semgrep severity equivalent to `HIGH`. | [Semgrep Rule Syntax](https://semgrep.dev/docs/writing-rules/rule-syntax); [Semgrep CLI Reference](https://semgrep.dev/docs/cli-reference) |
| `WARNING` | `medium` | Legacy Semgrep severity equivalent to `MEDIUM`. | [Semgrep Rule Syntax](https://semgrep.dev/docs/writing-rules/rule-syntax); [Semgrep CLI Reference](https://semgrep.dev/docs/cli-reference) |
| `INFO` | `info` | Direct informational match (legacy `INFO` preserved in `severity_raw`). | [`semgrep_output_v1.atd`](https://github.com/semgrep/semgrep-interfaces/blob/main/semgrep_output_v1.atd); [Semgrep CLI Reference](https://semgrep.dev/docs/cli-reference) |
| `EXPERIMENT` | `info` | Deprecated `match_severity` value; non-blocking informational with raw value preserved. | [`semgrep_output_v1.atd`](https://github.com/semgrep/semgrep-interfaces/blob/main/semgrep_output_v1.atd) |
| `INVENTORY` | `info` | Deprecated `match_severity` value; asset inventory entry with raw value preserved. | [`semgrep_output_v1.atd`](https://github.com/semgrep/semgrep-interfaces/blob/main/semgrep_output_v1.atd) |
| *(unmapped / absent)* | `info` | Envelope v0 fallback; declared raw value preserved in `severity_raw`. | Frozen envelope v0 contract |

Confidence mapping (`results[].extra.metadata.confidence`): `HIGH -> high`, `MEDIUM -> medium`, `LOW -> low`; default `medium`.

### Trivy (`trivy.json`)

Source fields: `Results[].Vulnerabilities[].Severity` and `Results[].Misconfigurations[].Severity` (case-insensitive lookup via uppercase key).

| Raw value | Mapped severity | Rationale | Source citation |
| --- | --- | --- | --- |
| `CRITICAL` | `critical` | Direct match (CVSS 9.0–10.0). | [Trivy Severity Selection](https://trivy.dev/latest/docs/scanner/vulnerability/#severity-selection); [Trivy Reporting](https://aquasecurity.github.io/trivy/latest/docs/configuration/reporting/) |
| `HIGH` | `high` | Direct match (CVSS 7.0–8.9). | [Trivy Severity Selection](https://trivy.dev/latest/docs/scanner/vulnerability/#severity-selection); [Trivy Reporting](https://aquasecurity.github.io/trivy/latest/docs/configuration/reporting/) |
| `MEDIUM` | `medium` | Direct match (CVSS 4.0–6.9). | [Trivy Severity Selection](https://trivy.dev/latest/docs/scanner/vulnerability/#severity-selection); [Trivy Reporting](https://aquasecurity.github.io/trivy/latest/docs/configuration/reporting/) |
| `LOW` | `low` | Direct match (CVSS 0.1–3.9). | [Trivy Severity Selection](https://trivy.dev/latest/docs/scanner/vulnerability/#severity-selection); [Trivy Reporting](https://aquasecurity.github.io/trivy/latest/docs/configuration/reporting/) |
| `UNKNOWN` | `info` | Vendor severity unassigned or undetermined; never invent a risk level. | [Trivy Severity Selection](https://trivy.dev/latest/docs/scanner/vulnerability/#severity-selection); Frozen envelope v0 contract |
| *(unmapped / absent)* | `info` | Envelope v0 fallback; declared raw value preserved in `severity_raw`. | Frozen envelope v0 contract |

Trivy JSON output does not include a separate confidence field; pack default is `medium`.

### Checkov (`checkov.json`)

Source fields: `results.failed_checks[].severity` (case-insensitive lookup via uppercase key).

| Raw value | Mapped severity | Rationale | Source citation |
| --- | --- | --- | --- |
| `CRITICAL` | `critical` | Direct match. | [Checkov CLI Reference](https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html); [Checkov Custom Policies](https://www.checkov.io/3.Custom%20Policies/YAML%20Custom%20Policies.html) |
| `HIGH` | `high` | Direct match. | [Checkov CLI Reference](https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html); [Checkov Custom Policies](https://www.checkov.io/3.Custom%20Policies/YAML%20Custom%20Policies.html) |
| `MEDIUM` | `medium` | Direct match. | [Checkov CLI Reference](https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html); [Checkov Custom Policies](https://www.checkov.io/3.Custom%20Policies/YAML%20Custom%20Policies.html) |
| `LOW` | `low` | Direct match. | [Checkov CLI Reference](https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html); [Checkov Custom Policies](https://www.checkov.io/3.Custom%20Policies/YAML%20Custom%20Policies.html) |
| `INFO` | `info` | Direct informational match. | [Checkov Custom Policies](https://www.checkov.io/3.Custom%20Policies/YAML%20Custom%20Policies.html) |
| `NONE` | `info` | No severity / non-failing level; raw value preserved in `severity_raw`. | [Checkov CLI Reference](https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html) |
| `UNKNOWN` | `info` | Unclassified severity; never invent a risk level. | [Checkov CLI Reference](https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html); Frozen envelope v0 contract |
| *(unmapped / null / absent)* | `info` | Envelope v0 fallback; declared non-null raw value preserved in `severity_raw`. | Frozen envelope v0 contract |

Checkov JSON output does not include a separate confidence field; pack default is `medium`.

## Pack Versioning Rule

Bump a pack's **minor** version for additive mapping changes that preserve existing `finding_id` values. Bump a pack's **major** version for any change that alters `finding_id` inputs or normalized path/location extraction for existing findings.
