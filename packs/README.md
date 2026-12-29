# Versioned Dialect Parsing Packs

Severity and confidence mappings live in versioned JSON data files in this directory rather than in engine Python code. Each pack carries its own `version` (semver) independent of the engine version and is stamped into the envelope's `pack` object (`{name, version}`).

All packs preserve the scanner's raw value in `severity_raw` whenever declared. Missing, empty, or unmapped severity values default to `info` (never invented).

## Pack Inventory

| Pack file | CLI `--in` | `output_dialect` | Pack version | Default `dialect_version` | Default confidence |
| --- | --- | --- | --- | --- | --- |
| [`semgrep.json`](semgrep.json) | `semgrep` | `semgrep-json` | `0.1.0` | `1` | `medium` |
| [`trivy.json`](trivy.json) | `trivy` | `trivy-json` | `0.1.0` | `unknown` | `medium` |
| [`checkov.json`](checkov.json) | `checkov` | `checkov-json` | `0.1.0` | `unknown` | `medium` |
| [`grype.json`](grype.json) | `grype` | `grype-json` | `0.1.0` | `16` | `medium` |
| [`noir.json`](noir.json) | `noir` | `noir-json` | `0.1.0` | `1` | `low` |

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

### Grype (`grype.json`)

Source fields: `matches[].vulnerability.severity` (case-insensitive lookup via uppercase key). `ignoredMatches` entries are validated as objects when present and excluded from active findings. Declared `schema.version` accepts forward-compatible dotted numeric strings matching `\A[0-9]+(?:\.[0-9]+)*\Z` (default `"16"`); invalid or control-character values are rejected. Package coordinates populate `location.purl` from `matches[].artifact.purl`; dependency findings omit `start_line`/`end_line`.

| Raw value | Mapped severity | Rationale | Source citation |
| --- | --- | --- | --- |
| `CRITICAL` | `critical` | Direct match (CVSS 9.0–10.0 tier). | [Anchore Grype Reference](https://oss.anchore.com/docs/reference/); [Grype Vulnerability Guide](https://oss.anchore.com/docs/guides/vulnerability/); [Grype Schema](https://github.com/anchore/grype/tree/main/schema/grype) |
| `HIGH` | `high` | Direct match (CVSS 7.0–8.9 tier). | [Anchore Grype Reference](https://oss.anchore.com/docs/reference/); [Grype Vulnerability Guide](https://oss.anchore.com/docs/guides/vulnerability/); [Grype Schema](https://github.com/anchore/grype/tree/main/schema/grype) |
| `MEDIUM` | `medium` | Direct match (CVSS 4.0–6.9 tier). | [Anchore Grype Reference](https://oss.anchore.com/docs/reference/); [Grype Vulnerability Guide](https://oss.anchore.com/docs/guides/vulnerability/); [Grype Schema](https://github.com/anchore/grype/tree/main/schema/grype) |
| `LOW` | `low` | Direct match (CVSS 0.1–3.9 tier). | [Anchore Grype Reference](https://oss.anchore.com/docs/reference/); [Grype Vulnerability Guide](https://oss.anchore.com/docs/guides/vulnerability/); [Grype Schema](https://github.com/anchore/grype/tree/main/schema/grype) |
| `NEGLIGIBLE` | `info` | Minimal/informational tier below `low`; raw value preserved in `severity_raw`. | [Grype Vulnerability Guide](https://oss.anchore.com/docs/guides/vulnerability/); [Grype Schema](https://github.com/anchore/grype/tree/main/schema/grype) |
| `UNKNOWN` | `info` | Upstream severity unassigned or undetermined; never invent a risk level. | [Grype Vulnerability Guide](https://oss.anchore.com/docs/guides/vulnerability/); Frozen envelope v0 contract |
| *(unmapped / absent)* | `info` | Envelope v0 fallback; declared raw value preserved in `severity_raw`. | Frozen envelope v0 contract |

Grype match JSON does not declare a normalized confidence enum; pack default is `medium`.

### OWASP Noir (`noir.json`)

Source fields: `endpoints[].severity` (normally omitted in endpoint discovery output) and `passive_results[].info.severity` (when passive scanning `-P` is enabled), case-insensitive lookup via uppercase key. Endpoint findings populate `location.method` and `location.endpoint` (with optional `details.code_paths[0].path` and `details.code_paths[0].line`).

| Raw value | Mapped severity | Rationale | Source citation |
| --- | --- | --- | --- |
| `CRITICAL` | `critical` | Direct match for declared critical findings (e.g. passive rules). | [OWASP Noir Output Formats](https://owasp-noir.github.io/noir/usage/output_formats/); [OWASP Noir](https://github.com/owasp-noir/noir) |
| `HIGH` | `high` | Direct match for declared high findings. | [OWASP Noir Output Formats](https://owasp-noir.github.io/noir/usage/output_formats/); [OWASP Noir](https://github.com/owasp-noir/noir) |
| `MEDIUM` | `medium` | Direct match for declared medium findings. | [OWASP Noir Output Formats](https://owasp-noir.github.io/noir/usage/output_formats/); [OWASP Noir](https://github.com/owasp-noir/noir) |
| `LOW` | `low` | Direct match for declared low findings. | [OWASP Noir Output Formats](https://owasp-noir.github.io/noir/usage/output_formats/); [OWASP Noir](https://github.com/owasp-noir/noir) |
| `INFO` | `info` | Direct informational match. | [OWASP Noir Output Formats](https://owasp-noir.github.io/noir/usage/output_formats/); [OWASP Noir](https://github.com/owasp-noir/noir) |
| `UNKNOWN` | `info` | Unclassified severity; never invent a risk level. | [OWASP Noir Output Formats](https://owasp-noir.github.io/noir/usage/output_formats/); Frozen envelope v0 contract |
| *(unmapped / absent)* | `info` | Endpoint discovery omits severity; default to `info` with raw value preserved when declared. | Frozen envelope v0 contract |

OWASP Noir JSON output does not emit a confidence field; pack default is **`low`** per envelope v0 contract (do not invent higher confidence for static endpoint inventory).

## Pack Versioning Rule

Bump a pack's **minor** version for additive mapping changes that preserve existing `finding_id` values. Bump a pack's **major** version for any change that alters `finding_id` inputs or normalized path/location extraction for existing findings.
