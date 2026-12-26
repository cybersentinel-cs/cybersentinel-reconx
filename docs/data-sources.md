# Data Sources

ReconX 0.1.0 uses the following sources.

| Source | Collection method | Data returned | Network behavior |
|---|---|---|---|
| DNS | System resolver | IPv4 and IPv6 addresses | DNS queries through the configured resolver |
| DNS-over-HTTPS | Google Public DNS JSON API | MX, TXT, NS, CAA, and SOA records | HTTPS DNS queries |
| RDAP | rdap.org | Registration handle, status, events, nameservers | HTTPS request to a public RDAP service |
| Certificate Transparency | crt.sh | Logged hostnames and issuer names | HTTPS request to a public CT search service |
| Email security | Google Public DNS | Apex SPF TXT and `_dmarc` TXT records; basic SPF/DMARC findings | HTTPS DNS queries |

## Limitations

- DNS results reflect the configured resolver and may be affected by caching or split-horizon DNS.
- DNS-over-HTTPS results reflect the public resolver's view and may differ from internal DNS.
- RDAP fields vary by registry and may be absent or redacted.
- Certificate Transparency records are historical public logs, not proof that a hostname is currently active.
- SPF/DMARC checks are limited DNS indicators. They do not evaluate SPF mechanisms, DKIM, message alignment, sending infrastructure, or actual mail delivery.
- A DMARC policy of `none` provides monitoring rather than enforcement; `quarantine` and `reject` indicate requested enforcement policies, not proof of correct deployment.
- Third-party services may rate-limit, change response formats, or become unavailable.

## Data handling

Reports can contain infrastructure and organizational metadata. Store them securely, restrict access, and retain them only as long as required by the assessment.
