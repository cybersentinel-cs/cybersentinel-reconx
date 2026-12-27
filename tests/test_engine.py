import math

import pytest

from cybersentinel_reconx.engine import ReconEngine


def test_engine_returns_all_source_results(monkeypatch):
    engine = ReconEngine()
    monkeypatch.setattr(engine.dns, "lookup", lambda domain: {"A": ["192.0.2.1"], "AAAA": []})
    monkeypatch.setattr(engine.doh, "lookup", lambda domain: {"MX": [], "TXT": []})
    monkeypatch.setattr(
        engine.doh, "lookup_dnssec", lambda domain: {"status": "validated"}
    )
    monkeypatch.setattr(engine.rdap, "lookup", lambda domain: {"ldh_name": domain})
    monkeypatch.setattr(engine.ct, "lookup", lambda domain: {"count": 1, "entries": []})

    report = engine.run("Example.com")
    assert report.target == "example.com"
    assert [item.source for item in report.sources] == [
        "dns", "dns_records", "dnssec_validation", "rdap", "certificate_transparency"
    ]
    assert all(item.status == "success" for item in report.sources)
    assert report.sources[2].data["status"] == "validated"
    assert "email_security" in report.sources[1].data
    assert report.sources[1].data["email_security"]["spf_record_count"] == 0


def test_engine_keeps_partial_results_when_provider_fails(monkeypatch):
    engine = ReconEngine()
    monkeypatch.setattr(engine.dns, "lookup", lambda domain: {"A": [], "AAAA": []})
    monkeypatch.setattr(engine.doh, "lookup", lambda domain: {"MX": []})
    monkeypatch.setattr(
        engine.doh, "lookup_dnssec", lambda domain: {"status": "not_validated"}
    )
    monkeypatch.setattr(
        engine.doh, "lookup_dnssec", lambda domain: {"status": "not_validated"}
    )

    def fail(_domain):
        raise RuntimeError("provider unavailable")

    monkeypatch.setattr(engine.rdap, "lookup", fail)
    monkeypatch.setattr(engine.ct, "lookup", lambda domain: {"count": 0, "entries": []})

    report = engine.run("example.com")
    assert report.sources[3].status == "error"
    assert report.sources[3].error == "provider unavailable"
    assert report.sources[4].status == "success"


def test_engine_can_skip_certificate_transparency(monkeypatch):
    engine = ReconEngine()
    monkeypatch.setattr(engine.dns, "lookup", lambda domain: {"A": [], "AAAA": []})
    monkeypatch.setattr(engine.doh, "lookup", lambda domain: {"MX": []})
    monkeypatch.setattr(
        engine.doh, "lookup_dnssec", lambda domain: {"status": "not_validated"}
    )
    monkeypatch.setattr(engine.rdap, "lookup", lambda domain: {})

    report = engine.run("example.com", include_ct=False)
    assert len(report.sources) == 4


def test_engine_can_skip_doh(monkeypatch):
    engine = ReconEngine()
    monkeypatch.setattr(engine.dns, "lookup", lambda domain: {"A": [], "AAAA": []})
    monkeypatch.setattr(engine.rdap, "lookup", lambda domain: {})

    report = engine.run("example.com", include_ct=False, include_doh=False)
    assert [item.source for item in report.sources] == ["dns", "rdap"]


@pytest.mark.parametrize("timeout", [0, -1, math.inf, -math.inf, math.nan])
def test_timeout_must_be_finite_and_positive(timeout):
    with pytest.raises(ValueError):
        ReconEngine(timeout=timeout)


def test_dnssec_failure_does_not_discard_other_sources(monkeypatch):
    engine = ReconEngine()
    monkeypatch.setattr(engine.dns, "lookup", lambda domain: {"A": [], "AAAA": []})
    monkeypatch.setattr(engine.doh, "lookup", lambda domain: {"MX": []})
    monkeypatch.setattr(
        engine.doh, "lookup_dnssec", lambda domain: {"status": "not_validated"}
    )

    def fail(_domain):
        raise RuntimeError("DNSSEC resolver unavailable")

    monkeypatch.setattr(engine.doh, "lookup_dnssec", fail)
    monkeypatch.setattr(engine.rdap, "lookup", lambda domain: {})
    monkeypatch.setattr(engine.ct, "lookup", lambda domain: {"count": 0, "entries": []})

    report = engine.run("example.com")
    dnssec = next(item for item in report.sources if item.source == "dnssec_validation")
    assert dnssec.status == "error"
    assert dnssec.error == "DNSSEC resolver unavailable"
    assert report.sources[-1].status == "success"
