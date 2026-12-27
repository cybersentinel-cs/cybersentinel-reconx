import json

import pytest

from cybersentinel_reconx.providers import (
    CertificateTransparencyClient,
    DNSOverHTTPSClient,
    ProviderError,
    RDAPClient,
    _get_json,
)


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return json.dumps(self.payload).encode()


def test_get_json_decodes_payload(monkeypatch):
    import cybersentinel_reconx.providers as providers

    monkeypatch.setattr(providers, "urlopen", lambda *_args, **_kwargs: FakeResponse({"ok": True}))
    assert _get_json("https://example.test", 1) == {"ok": True}


def test_get_json_wraps_network_error(monkeypatch):
    import cybersentinel_reconx.providers as providers

    def fail(*_args, **_kwargs):
        raise OSError("offline")

    monkeypatch.setattr(providers, "urlopen", fail)
    with pytest.raises(ProviderError):
        _get_json("https://example.test", 1)


def test_doh_returns_selected_record_types(monkeypatch):
    import cybersentinel_reconx.providers as providers

    def fake_get_json(url, _timeout):
        if "name=_dmarc.example.com" in url:
            return {"Answer": [{"data": '"v=DMARC1; p=reject"'}]}
        if "type=MX" in url:
            return {"Answer": [{"data": "10 mail.example.com."}]}
        if "type=TXT" in url:
            return {"Answer": [{"data": '"v=spf1 -all"'}]}
        if "type=NS" in url:
            return {"Answer": [{"data": "ns1.example.com."}]}
        return {"Answer": []}

    monkeypatch.setattr(providers, "_get_json", fake_get_json)
    result = DNSOverHTTPSClient().lookup("example.com")
    assert result["MX"] == ["10 mail.example.com."]
    assert result["TXT"] == ['"v=spf1 -all"']
    assert result["NS"] == ["ns1.example.com."]
    assert result["CAA"] == []
    assert result["SOA"] == []
    assert result["DMARC"] == ['"v=DMARC1; p=reject"']


def test_doh_rejects_malformed_answer(monkeypatch):
    import cybersentinel_reconx.providers as providers

    monkeypatch.setattr(providers, "_get_json", lambda *_args: {"Answer": {}})
    with pytest.raises(ProviderError):
        DNSOverHTTPSClient().lookup("example.com")


def test_rdap_normalizes_fields(monkeypatch):
    import cybersentinel_reconx.providers as providers

    monkeypatch.setattr(
        providers,
        "_get_json",
        lambda *_args: {
            "handle": "EXAMPLE",
            "ldhName": "example.com",
            "status": ["active"],
            "events": [{"eventAction": "registration", "eventDate": "2020-01-01"}],
            "nameservers": [{"ldhName": "ns1.example.com"}],
        },
    )
    result = RDAPClient().lookup("example.com")
    assert result["ldh_name"] == "example.com"
    assert result["events"][0]["action"] == "registration"
    assert result["nameservers"] == ["ns1.example.com"]


def test_ct_normalizes_and_deduplicates_hostnames(monkeypatch):
    import cybersentinel_reconx.providers as providers

    monkeypatch.setattr(
        providers,
        "_get_json",
        lambda *_args: [
            {"id": 1, "name_value": "*.example.com\nwww.example.com", "issuer_name": "CA"},
            {"id": 2, "name_value": "api.example.com", "issuer_name": "CA"},
            {"id": 3, "name_value": "notexample.com", "issuer_name": "CA"},
            {"id": 4, "name_value": "example.com.evil.test", "issuer_name": "CA"},
        ],
    )
    result = CertificateTransparencyClient().lookup("example.com")
    hostnames = [item["hostname"] for item in result["entries"]]
    assert result["count"] == 3
    assert hostnames.count("www.example.com") == 1
    assert "notexample.com" not in hostnames
    assert "example.com.evil.test" not in hostnames


def test_rdap_rejects_non_object_payload(monkeypatch):
    import cybersentinel_reconx.providers as providers

    monkeypatch.setattr(providers, "_get_json", lambda *_args: [])
    with pytest.raises(ProviderError):
        RDAPClient().lookup("example.com")


def test_ct_rejects_non_list_payload(monkeypatch):
    import cybersentinel_reconx.providers as providers

    monkeypatch.setattr(providers, "_get_json", lambda *_args: {})
    with pytest.raises(ProviderError):
        CertificateTransparencyClient().lookup("example.com")


def test_dnssec_lookup_reports_validated_response(monkeypatch):
    import cybersentinel_reconx.providers as providers

    monkeypatch.setattr(
        providers,
        "_get_json",
        lambda *_args: {"Status": 0, "AD": True},
    )
    result = DNSOverHTTPSClient().lookup_dnssec("example.com")
    assert result["status"] == "validated"
    assert result["authenticated_data"] is True
    assert result["resolver"] == "Google Public DNS"


def test_dnssec_lookup_does_not_claim_validation_when_ad_is_false(monkeypatch):
    import cybersentinel_reconx.providers as providers

    monkeypatch.setattr(
        providers,
        "_get_json",
        lambda *_args: {"Status": 0, "AD": False},
    )
    result = DNSOverHTTPSClient().lookup_dnssec("example.com")
    assert result["status"] == "not_validated"


def test_dnssec_lookup_marks_nonzero_response_indeterminate(monkeypatch):
    import cybersentinel_reconx.providers as providers

    monkeypatch.setattr(
        providers,
        "_get_json",
        lambda *_args: {"Status": 2, "AD": False},
    )
    result = DNSOverHTTPSClient().lookup_dnssec("example.com")
    assert result["status"] == "indeterminate"


def test_dnssec_lookup_rejects_malformed_response(monkeypatch):
    import cybersentinel_reconx.providers as providers

    monkeypatch.setattr(providers, "_get_json", lambda *_args: {"Status": "ok"})
    with pytest.raises(ProviderError):
        DNSOverHTTPSClient().lookup_dnssec("example.com")
