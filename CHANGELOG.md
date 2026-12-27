# Changelog

All notable changes to CyberSentinel ReconX are documented here.

## [Unreleased]

### Added
- DNSSEC validation status using the DNS-over-HTTPS authenticated-data flag, isolated as an independent source result.

## [0.1.0] - 2026-12-25

### Added
- Initial passive-first domain reconnaissance workflow.
- DNS A and AAAA address discovery.
- RDAP registration metadata collection.
- Certificate Transparency hostname discovery.
- DNS-over-HTTPS collection for MX, TXT, NS, CAA, and SOA records.
- Passive SPF and DMARC posture indicators, including missing and duplicate SPF detection.
- JSON report serialization and command-line interface.
- Input validation, provider fault isolation, documentation, and automated tests.
- GitHub Actions quality workflow.
