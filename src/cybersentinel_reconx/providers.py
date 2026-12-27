"""External and system-backed intelligence providers."""

import json
import socket
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

_USER_AGENT = (
    "CyberSentinel-ReconX/0.1.0 "
    "(+https://github.com/cybersentinel-cs/cybersentinel-reconx)"
)


class ProviderError(RuntimeError):
    """Raised when an intelligence provider cannot return usable data."""


def _get_json(url: str, timeout: float) -> Any:
    request = Request(url, headers={"Accept": "application/json", "User-Agent": _USER_AGENT})
    try:
        with urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ProviderError(f"Source request failed: {exc}") from exc


class DNSResolver:
    """Resolve A and AAAA records through the configured system resolver."""

    def lookup(self, domain: str) -> dict[str, list[str]]:
        try:
            results = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ProviderError(f"DNS resolution failed: {exc}") from exc

        ipv4 = sorted({item[4][0] for item in results if item[0] == socket.AF_INET})
        ipv6 = sorted({item[4][0] for item in results if item[0] == socket.AF_INET6})
        return {"A": ipv4, "AAAA": ipv6}


class DNSOverHTTPSClient:
    """Retrieve selected DNS records through Google's public DNS-over-HTTPS JSON API."""

    RECORD_TYPES = ("MX", "TXT", "NS", "CAA", "SOA")

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = timeout

    def _query_txt(self, name: str) -> list[str]:
        payload = _get_json(
            f"https://dns.google/resolve?name={quote(name, safe='')}&type=TXT",
            self.timeout,
        )
        if not isinstance(payload, dict):
            raise ProviderError("DNS-over-HTTPS returned an unexpected response format.")
        answers = payload.get("Answer", [])
        if not isinstance(answers, list):
            raise ProviderError("DNS-over-HTTPS returned malformed answer data.")
        return [
            item["data"] for item in answers
            if isinstance(item, dict) and isinstance(item.get("data"), str)
        ]

    def lookup_dnssec(self, domain: str) -> dict[str, Any]:
        """Read the resolver's DNSSEC validation signal for the target domain."""
        payload = _get_json(
            f"https://dns.google/resolve?name={quote(domain, safe='')}&type=A&do=1",
            self.timeout,
        )
        if not isinstance(payload, dict):
            raise ProviderError("DNSSEC lookup returned an unexpected response format.")
        authenticated_data = payload.get("AD", False)
        response_code = payload.get("Status")
        if not isinstance(authenticated_data, bool) or not isinstance(response_code, int):
            raise ProviderError("DNSSEC lookup returned malformed validation metadata.")
        if response_code == 0 and authenticated_data:
            status = "validated"
        elif response_code == 0:
            status = "not_validated"
        else:
            status = "indeterminate"
        return {
            "status": status,
            "authenticated_data": authenticated_data,
            "response_code": response_code,
            "resolver": "Google Public DNS",
            "query_type": "A",
        }

    def lookup(self, domain: str) -> dict[str, list[str]]:
        records: dict[str, list[str]] = {}
        encoded_domain = quote(domain, safe="")
        for record_type in self.RECORD_TYPES:
            payload = _get_json(
                f"https://dns.google/resolve?name={encoded_domain}&type={record_type}",
                self.timeout,
            )
            if not isinstance(payload, dict):
                raise ProviderError("DNS-over-HTTPS returned an unexpected response format.")
            answers = payload.get("Answer", [])
            if not isinstance(answers, list):
                raise ProviderError("DNS-over-HTTPS returned malformed answer data.")
            records[record_type] = [
                item["data"] for item in answers
                if isinstance(item, dict) and isinstance(item.get("data"), str)
            ]
        records["DMARC"] = self._query_txt(f"_dmarc.{domain}")
        return records

class RDAPClient:
    """Retrieve public domain registration data using the RDAP bootstrap service."""

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = timeout

    def lookup(self, domain: str) -> dict[str, Any]:
        payload = _get_json(f"https://rdap.org/domain/{quote(domain, safe='')}", self.timeout)
        if not isinstance(payload, dict):
            raise ProviderError("RDAP returned an unexpected response format.")
        events = payload.get("events", [])
        nameservers = payload.get("nameservers", [])
        return {
            "handle": payload.get("handle"),
            "ldh_name": payload.get("ldhName"),
            "status": payload.get("status", []),
            "events": [
                {"action": item.get("eventAction"), "date": item.get("eventDate")}
                for item in events if isinstance(item, dict)
            ],
            "nameservers": [
                item.get("ldhName") for item in nameservers
                if isinstance(item, dict) and item.get("ldhName")
            ],
        }


class CertificateTransparencyClient:
    """Search publicly available Certificate Transparency entries via crt.sh."""

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = timeout

    def lookup(self, domain: str) -> dict[str, Any]:
        payload = _get_json(
            f"https://crt.sh/?q=%25.{quote(domain, safe='')}&output=json",
            self.timeout,
        )
        if not isinstance(payload, list):
            raise ProviderError("Certificate Transparency returned an unexpected response format.")

        entries: dict[str, dict[str, str]] = {}
        for item in payload:
            if not isinstance(item, dict):
                continue
            name = item.get("name_value")
            issuer = item.get("issuer_name")
            if not isinstance(name, str):
                continue
            for hostname in name.splitlines():
                hostname = hostname.strip().lower()
                if hostname.startswith("*."):
                    hostname = hostname[2:]
                in_scope = hostname == domain or hostname.endswith(f".{domain}")
                if hostname and in_scope:
                    entry_id = str(item.get("id", ""))
                    entries.setdefault(
                        hostname,
                        {
                            "hostname": hostname,
                            "issuer": str(issuer or ""),
                            "entry_id": entry_id,
                        },
                    )
        records = sorted(entries.values(), key=lambda row: row["hostname"])
        return {"count": len(records), "entries": records}
