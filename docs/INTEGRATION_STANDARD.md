# CyberSentinel Integration Standard

**Status:** Draft  
**Version:** 1.0  
**Applies to:** CyberSentinel security tools

## 1. Purpose

This document defines a common, additive representation for security findings produced by CyberSentinel tools. It enables future aggregation, filtering, deduplication, and cross-tool correlation without forcing tools to discard their native report structures.

The standard complements the [CyberSentinel Common Report Envelope](REPORTING_STANDARD.md). The report envelope describes a complete report; this document describes an individual normalized finding.

## 2. Compatibility principles

- Native tool-specific report fields remain available.
- Normalized findings are additive and must not silently replace native findings.
- A tool may have no normalized findings when it reports inventory or operational results only.
- Unknown optional fields must be ignored by consumers.
- Severity values use the common vocabulary: `critical`, `high`, `medium`, `low`, or `info`.
- Missing or uncertain values must remain explicitly unknown or null; consumers must not invent values.
- A normalized finding is an assessment result, not proof of compromise.

## 3. Normalized finding object

The following fields define the version 1.0 representation:

| Field | Type | Requirement | Description |
|---|---|---:|---|
| `finding_id` | string | Required | Stable identifier for this finding identity. |
| `schema_version` | string | Required | Normalized finding schema version, currently `1.0`. |
| `source_tool` | string | Required | Product name, including the CyberSentinel prefix. |
| `source_report_type` | string | Required | Stable report type from the common report envelope. |
| `source_finding_type` | string | Required | Tool-specific rule, code, or finding type. |
| `title` | string | Required | Short human-readable title. |
| `description` | string | Required | Explanation of the observation. |
| `severity` | string | Required | One of the five common severity values. |
| `confidence` | string or null | Optional | `high`, `medium`, `low`, or null when not assessed. |
| `category` | string or null | Optional | Broad classification, such as `authentication`, `network`, `email`, `dependency`, or `integrity`. |
| `target` | string or null | Optional | Safe identifier of the assessed asset or object. |
| `evidence_refs` | array of strings | Optional | References to evidence already represented in the native report. |
| `mitre_attack` | array of strings | Optional | MITRE ATT&CK technique identifiers when supported. |
| `remediation` | string or null | Optional | Practical corrective guidance. |
| `observed_at` | string or null | Optional | RFC 3339 timestamp with timezone, when the observation time is known. |

## 4. Finding identifier

A `finding_id` must be deterministic for the same logical finding identity. It should be generated as a SHA-256 digest over a canonical, UTF-8 encoded representation of stable identity fields, for example:

- source tool identifier;
- source report type;
- source finding type;
- a safe target identifier, when available;
- a stable rule or object discriminator, when available.

The canonicalization algorithm and field order must be documented by each implementation. The identifier must not include report generation timestamps, random values, mutable descriptions, or raw evidence content.

### Sensitive-data safeguards

- Never derive an identifier from plaintext passwords, password hashes, authentication tokens, API keys, or private blocklist entries.
- PassAudit identifiers must use policy/finding metadata and a non-secret record discriminator only. They must never use password material.
- Do not place sensitive evidence in `target`, `evidence_refs`, or any other normalized field.
- A digest is an identifier, not a signature and not proof of evidence integrity.

## 5. Severity and confidence

Severity describes potential impact, not certainty:

- `critical`: severe impact requiring urgent attention.
- `high`: significant security risk.
- `medium`: meaningful risk requiring remediation.
- `low`: limited risk or hardening opportunity.
- `info`: informational observation without an established direct risk.

Confidence describes the strength of the evidence and is independent of severity. If a tool does not calculate confidence, it should omit the field or set it to null rather than manufacture a score.

## 6. Report integration

When a tool supports normalized findings, it may add a top-level `normalized_findings` array to its existing JSON report. The native report fields and native finding objects must remain intact.

An empty array means the tool evaluated the report and produced no normalized findings. Omission means the tool or report type does not yet implement this integration contract.

CSV output is outside the scope of this version.

## 7. Correlation boundaries

Matching `finding_id` values can identify the same logical finding identity across repeated reports from the same source. Cross-tool correlation requires additional explicit correlation rules and shared asset identity semantics; it must not be inferred from similar titles or severity alone.

Consumers should retain source tool, report type, evidence references, and timestamps so that correlated observations remain traceable to their original reports.

## 8. Versioning

This document uses semantic compatibility principles:

- Additive optional fields are backward-compatible.
- Removing or changing the meaning of a required field requires a major schema version.
- New optional fields may be introduced without changing the current major version.
- Implementations must declare the schema version they emit.

## 9. Implementation status

This document defines the target contract. Tool-by-tool adapters, validation, and correlation capabilities are introduced incrementally and must be covered by automated tests before being considered implemented.
