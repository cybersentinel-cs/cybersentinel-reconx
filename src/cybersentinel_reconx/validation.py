"""Input validation helpers."""

import ipaddress
import re

_DOMAIN_LABEL = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")


def normalize_domain(value: str) -> str:
    """Validate and normalize a DNS domain name."""
    candidate = value.strip()
    if candidate.endswith("."):
        candidate = candidate[:-1]
    if not candidate or len(candidate) > 253:
        raise ValueError("A valid domain name is required.")
    if "://" in candidate or "/" in candidate or "@" in candidate:
        raise ValueError("Provide a domain only, without a URL, path, or email address.")
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        pass
    else:
        raise ValueError("IP addresses are not accepted; provide a DNS domain name.")

    try:
        ascii_domain = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("The domain name contains invalid internationalized characters.") from exc

    if len(ascii_domain) > 253:
        raise ValueError("The normalized domain name exceeds the DNS length limit.")
    labels = ascii_domain.split(".")
    if len(labels) < 2 or any(not _DOMAIN_LABEL.fullmatch(label) for label in labels):
        raise ValueError("The domain name must contain valid DNS labels and a suffix.")
    if len(labels[-1]) < 2:
        raise ValueError("The top-level domain must contain at least two characters.")
    return ascii_domain
