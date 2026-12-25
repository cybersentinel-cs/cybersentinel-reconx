import socket

from cybersentinel_reconx.providers import DNSResolver, ProviderError


def test_dns_resolver_separates_address_families(monkeypatch):
    records = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::10", 0, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 0)),
    ]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_args, **_kwargs: records)
    assert DNSResolver().lookup("example.com") == {
        "A": ["192.0.2.10"],
        "AAAA": ["2001:db8::10"],
    }


def test_dns_resolver_wraps_lookup_error(monkeypatch):
    def fail(*_args, **_kwargs):
        raise socket.gaierror("not found")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    try:
        DNSResolver().lookup("example.com")
    except ProviderError as exc:
        assert "DNS resolution failed" in str(exc)
    else:
        raise AssertionError("Expected ProviderError")
