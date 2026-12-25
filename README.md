# CyberSentinel ReconX

**CyberSentinel ReconX** is a passive-first OSINT reconnaissance toolkit for security teams, analysts, and authorized security research.

## Features

- Domain input validation and normalization.
- DNS address discovery using the system resolver.
- Domain registration data through RDAP.
- Certificate Transparency discovery through crt.sh.
- Structured JSON reports with per-source error handling.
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
cs-reconx example.com --timeout 8 --output report.json
```

The default output is JSON on standard output. Use `--output` to save a report.

## Data sources and network behavior

- **DNS:** queries the configured system resolver for address records.
- **RDAP:** requests registration data from rdap.org.
- **Certificate Transparency:** requests publicly logged certificate entries from crt.sh.

External requests are made only for the domain explicitly supplied by the operator. Results depend on third-party availability, source policies, and network connectivity. ReconX does not guarantee completeness or accuracy.

## Responsible use

Only investigate domains you own or are explicitly authorized to assess, and comply with applicable laws, contracts, and source terms. Publicly accessible information can still be sensitive. Minimize collection, protect reports, and document your legal basis.

## Project status

Version 0.1.0 — Alpha. The current release provides foundational domain reconnaissance. Additional parsers, report formats, and analyst workflows may be added in later releases.

## License

MIT. See [LICENSE](LICENSE).
