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



def test_report_exposes_normalized_email_security_findings():
    report = ReconReport(
        target="example.com",
        generated_at="2026-01-01T00:00:00+00:00",
        sources=[
            SourceResult(
                source="dns_records",
                status="success",
                data={
                    "email_security": {
                        "findings": [
                            {
                                "control": "SPF",
                                "status": "warning",
                                "detail": "No SPF record was found.",
                            }
                        ]
                    }
                },
            )
        ],
    )
    finding = report.to_dict()["normalized_findings"][0]
    assert finding["schema_version"] == "1.0"
    assert finding["source_tool"] == "CyberSentinel ReconX"
    assert finding["source_report_type"] == "reconnaissance"
    assert finding["source_finding_type"] == "email_security.spf.warning"
    assert finding["severity"] == "medium"
    assert finding["target"] == "example.com"
    assert finding["evidence_refs"] == [
        "sources.dns_records.data.email_security.findings[0]"
    ]



def test_common_integration_report_normalizes_reconnaissance_data():
    from cybersentinel_reconx.integration import to_integration_report

    native = {
        "report_schema_version": "1.0",
        "report_type": "reconnaissance",
        "tool": "CyberSentinel ReconX",
        "version": "0.1.0",
        "generated_at": "2026-01-01T00:00:00+00:00",
        "target": "example.com",
        "sources": [
            {"source": "dns", "status": "success",
             "data": {"A": ["192.0.2.1"], "AAAA": []}},
            {"source": "rdap", "status": "error", "error": "offline"},
            {"source": "certificate_transparency", "status": "success",
             "data": {"entries": [{"hostname": "www.example.com"}]}},
        ],
        "normalized_findings": [
            {
                "finding_id": "stable-id",
                "source_finding_type": "email_security.spf.warning",
                "title": "SPF posture observation",
                "description": "No SPF record was found.",
                "severity": "medium",
                "category": "email_security",
                "confidence": None,
                "mitre_attack": [],
            }
        ],
    }
    report = to_integration_report(native, case_id="CASE-TEST")
    assert report["schema_version"] == "1.0"
    assert report["tool_version"] == "0.1.0"
    assert report["case_id"] == "CASE-TEST"
    assert report["summary"]["status"] == "partial"
    assert report["summary"]["sources_failed"] == 1
    assert report["findings"][0]["rule_id"] == "email_security.spf.warning"
    assert "confidence" not in report["findings"][0]
    assert {"type": "domain", "value": "example.com"} in report["observables"]
    assert {"type": "ip", "value": "192.0.2.1"} in report["observables"]
    assert {"type": "hostname", "value": "www.example.com"} in report["observables"]
    assert report["data"] == native
