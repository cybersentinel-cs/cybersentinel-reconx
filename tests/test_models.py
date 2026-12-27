from cybersentinel_reconx.models import ReconReport, SourceResult


def test_report_serializes_source_results():
    report = ReconReport(
        target="example.com",
        generated_at="2026-01-01T00:00:00+00:00",
        sources=[SourceResult(source="dns", status="success", data={"A": ["192.0.2.1"]})],
    )
    payload = report.to_dict()
    assert payload["tool"] == "CyberSentinel ReconX"
    assert payload["sources"][0]["data"]["A"] == ["192.0.2.1"]


def test_report_uses_common_cybersentinel_envelope():
    report = ReconReport(target="example.com", generated_at="2026-01-01T00:00:00+00:00")
    payload = report.to_dict()
    assert payload["report_schema_version"] == "1.0"
    assert payload["report_type"] == "reconnaissance"
    assert payload["tool"] == "CyberSentinel ReconX"
    assert payload["version"] == "0.1.0"
    assert payload["generated_at"] == "2026-01-01T00:00:00+00:00"
    assert payload["target"] == "example.com"
