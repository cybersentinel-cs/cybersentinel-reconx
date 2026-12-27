# CyberSentinel Common Report Envelope

**Schema version:** 1.0  
**Status:** Initial compatibility contract

All CyberSentinel tools that emit structured JSON reports should expose these top-level metadata fields:

| Field | Type | Requirement | Meaning |
|---|---|---|---|
| `report_schema_version` | string | Required | Version of this shared envelope contract; currently `1.0`. |
| `report_type` | string | Required | Stable, tool-specific report category. |
| `tool` | string | Required | Product name, prefixed with CyberSentinel. |
| `version` | string | Required | Producing tool's version. |
| `generated_at` | string | Required | RFC 3339/ISO 8601 timestamp with UTC offset; UTC is preferred. |

## Compatibility rules

1. Existing tool-specific fields remain at the top level during schema 1.x.
2. Adding optional fields is backward-compatible; removing or changing field meaning requires a new major schema version.
3. Timestamps must include a timezone offset. UTC timestamps should use `Z` or `+00:00`.
4. Tool names and report types are stable identifiers, not display text to be localized.
5. Findings must preserve their original evidence and must not invent certainty. Severity values, when present, use `critical`, `high`, `medium`, `low`, or `info`.
6. Sensitive data must be minimized. Passwords, authentication secrets, API keys, and private blocklist entries must never appear in reports.
7. A report is an assessment artifact, not proof of compromise or proof of integrity unless a separately verified signature establishes that property.

## Current report types

| Tool | Report type |
|---|---|
| CyberSentinel LogHunter | `log_analysis` |
| CyberSentinel ReconX | `reconnaissance` |
| CyberSentinel NetScope | `network_scan` |
| CyberSentinel MailSleuth | `email_analysis` |
| CyberSentinel HashGuard | `integrity_baseline`, `integrity_verification` |
| CyberSentinel VulnCheck | `dependency_audit` |
| CyberSentinel PassAudit | `password_audit` |
| CyberSentinel ForensiX | `digital_forensics` |

This contract standardizes the envelope only. Each tool retains its domain-specific payload and validation rules.
