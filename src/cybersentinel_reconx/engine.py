"""Reconnaissance orchestration."""

import math
from typing import Any

from cybersentinel_reconx.email_security import analyze_email_security
from cybersentinel_reconx.models import ReconReport, SourceResult
from cybersentinel_reconx.providers import (
    CertificateTransparencyClient,
    DNSOverHTTPSClient,
    DNSResolver,
    RDAPClient,
)
from cybersentinel_reconx.validation import normalize_domain


class ReconEngine:
    """Run scoped domain intelligence collection."""

    def __init__(self, timeout: float = 10.0) -> None:
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Timeout must be a finite number greater than zero.")
        self.dns = DNSResolver()
        self.doh = DNSOverHTTPSClient(timeout)
        self.rdap = RDAPClient(timeout)
        self.ct = CertificateTransparencyClient(timeout)

    def _lookup_dns_records(self, domain: str) -> dict[str, Any]:
        """Collect public DNS records and derive limited email-security findings."""
        records = self.doh.lookup(domain)
        return {
            "records": records,
            "email_security": analyze_email_security(records),
        }

    @staticmethod
    def _collect(source: str, callback: Any) -> SourceResult:
        try:
            data = callback()
            return SourceResult(source=source, status="success", data=data)
        except Exception as exc:  # Provider failures must not discard other source results.
            return SourceResult(source=source, status="error", error=str(exc))

    def run(
        self,
        target: str,
        include_ct: bool = True,
        include_doh: bool = True,
    ) -> ReconReport:
        """Collect DNS, DNS-over-HTTPS, RDAP, and optional CT data."""
        domain = normalize_domain(target)
        report = ReconReport.create(domain)
        report.sources.append(
            self._collect("dns", lambda: self.dns.lookup(domain))
        )
        if include_doh:
            report.sources.append(
                self._collect("dns_records", lambda: self._lookup_dns_records(domain))
            )
            report.sources.append(
                self._collect("dnssec_validation", lambda: self.doh.lookup_dnssec(domain))
            )
        report.sources.append(
            self._collect("rdap", lambda: self.rdap.lookup(domain))
        )
        if include_ct:
            report.sources.append(
                self._collect("certificate_transparency", lambda: self.ct.lookup(domain))
            )
        return report
