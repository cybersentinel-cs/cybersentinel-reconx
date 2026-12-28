# CyberSentinel ReconX

**CyberSentinel ReconX** is a passive-first OSINT reconnaissance toolkit for security teams, analysts, and authorized security research.

## Features

- Domain input validation and normalization.
- DNS A and AAAA address discovery using the system resolver.
- DNS-over-HTTPS collection for MX, TXT, NS, CAA, and SOA records.
- DNSSEC validation signal from the resolver's authenticated-data (AD) response flag.
- Domain registration data through RDAP.
- Certificate Transparency discovery through crt.sh.
- Passive email-security posture checks for SPF and DMARC DNS records.
- Findings for missing or multiple SPF records and DMARC enforcement policies.
- Structured JSON and source-oriented CSV reports using the CyberSentinel common report envelope (schema 1.0).
- Python 3.10+ and a dependency-free runtime.

ReconX does not perform port scanning, exploitation, brute forcing, or vulnerability testing.

## Installation

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
```

## Usage

```bash
cs-reconx example.com
cs-reconx example.com --no-ct
cs-reconx example.com --no-doh
cs-reconx example.com --format csv --output report.csv
cs-reconx example.com --timeout 8 --output report.json
cs-reconx example.com --output native-report.json --integration-output case-report.json --case-id CASE-2026-001
```

The default output is JSON on standard output. Use `--format csv` for a source-oriented CSV report and `--output` to save the native report. Add `--integration-output` to write a second JSON file using the suite-wide Integration Report v1.0 envelope; `--case-id` attaches an analyst-assigned case identifier. The native JSON/CSV output remains unchanged. Integration exports include normalized email-security findings, domain/IP/hostname observables, source status provenance, and the original ReconX report under `data`.

## Report format

JSON reports include the shared `report_schema_version`, `report_type`, `tool`, `version`, and `generated_at` metadata while retaining ReconX-specific fields. See [the reporting standard](docs/REPORTING_STANDARD.md).

The suite-wide normalized finding contract is documented in [the integration standard](docs/INTEGRATION_STANDARD.md). It defines a common finding representation and safe, deterministic finding identifiers. ReconX supports an opt-in export of the common report envelope while retaining its native report and normalized finding details. Other tool adapters and cross-tool correlation are being implemented incrementally.

## Data sources and network behavior

- **DNS:** queries the configured system resolver for A and AAAA records.
- **DNS-over-HTTPS:** requests MX, TXT, NS, CAA, and SOA records from Google Public DNS.
- **DNSSEC:** reads the AD flag and response code from a DNS-over-HTTPS A-record query. `validated` means the resolver reports authenticated data; `not_validated` does not distinguish unsigned data from data the resolver did not validate, and errors are reported as indeterminate.
- **RDAP:** requests registration data from rdap.org.
- **Certificate Transparency:** requests publicly logged certificate entries from crt.sh.
- **Email security:** checks apex TXT records and the `_dmarc` TXT record through Google Public DNS. It reports basic SPF/DMARC presence and policy signals; it does not validate SPF mechanisms, DKIM selectors, message authentication, or mail delivery.

External requests are made only for the domain explicitly supplied by the operator. Results depend on third-party availability, source policies, and network connectivity. ReconX does not guarantee completeness or accuracy.

## Responsible use

Only investigate domains you own or are explicitly authorized to assess, and comply with applicable laws, contracts, and source terms. Publicly accessible information can still be sensitive. Minimize collection, protect reports, and document your legal basis.

## Project status

Version 0.1.0 — Alpha. The current release provides foundational domain reconnaissance. Additional parsers, report formats, and analyst workflows may be added in later releases. Email-security findings are intentionally limited indicators and must not be treated as a full mail-security assessment.

## License

MIT. See [LICENSE](LICENSE).
