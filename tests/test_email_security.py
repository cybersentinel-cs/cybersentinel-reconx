import pytest

from cybersentinel_reconx.email_security import analyze_email_security


def test_reports_enforced_dmarc_policy_and_single_spf():
    result = analyze_email_security({
        "MX": ["10 mail.example.com."],
        "TXT": ['"v=spf1 include:mail.example.com -all"'],
        "DMARC": ['"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'],
    })
    assert result["spf_record_count"] == 1
    assert result["dmarc_record_count"] == 1
    assert result["dmarc_policy"] == "reject"
    assert {item["status"] for item in result["findings"]} == {"info", "good"}


def test_warns_when_spf_and_dmarc_are_missing():
    result = analyze_email_security({"MX": [], "TXT": [], "DMARC": []})
    statuses = {item["control"]: item["status"] for item in result["findings"]}
    assert statuses["SPF"] == "warning"
    assert statuses["DMARC"] == "warning"
    assert statuses["MX"] == "info"


def test_flags_multiple_spf_records():
    result = analyze_email_security({
        "MX": ["mail.example.com"],
        "TXT": ["v=spf1 -all", "v=spf1 ~all"],
        "DMARC": ["v=DMARC1; p=quarantine"],
    })
    statuses = {item["control"]: item["status"] for item in result["findings"]}
    assert statuses["SPF"] == "high"


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("v=DMARC1; p=none", "none"),
        ("v=DMARC1; p=quarantine", "quarantine"),
        ("v=DMARC1; p=reject", "reject"),
        ("v=DMARC1; rua=mailto:security@example.com", None),
    ],
)
def test_parses_dmarc_policy(record, expected):
    result = analyze_email_security({"TXT": [], "DMARC": [record], "MX": []})
    assert result["dmarc_policy"] == expected
