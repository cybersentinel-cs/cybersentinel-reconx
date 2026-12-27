import pytest

from cybersentinel_reconx.integration import normalize_finding


def _finding(**overrides):
    values = {
        "source_tool": "CyberSentinel ReconX",
        "source_report_type": "reconnaissance",
        "source_finding_type": "email_security.spf.warning",
        "title": "SPF posture observation",
        "description": "No SPF record was found.",
        "severity": "warning",
        "target": "example.com",
        "evidence_ref": "sources.dns_records.data.email_security.findings[0]",
        "category": "email_security",
    }
    values.update(overrides)
    return normalize_finding(**values)


def test_finding_id_is_stable_for_same_identity():
    first = _finding()
    second = _finding(description="A different explanation.")
    assert first["finding_id"] == second["finding_id"]


def test_finding_id_changes_for_a_different_target():
    assert _finding()["finding_id"] != _finding(target="other.example")["finding_id"]


@pytest.mark.parametrize(
    ("source_severity", "expected"),
    [
        ("critical", "critical"),
        ("high", "high"),
        ("warning", "medium"),
        ("good", "info"),
        ("info", "info"),
    ],
)
def test_severity_is_normalized(source_severity, expected):
    assert _finding(severity=source_severity)["severity"] == expected


def test_unknown_severity_is_rejected():
    with pytest.raises(ValueError, match="Unsupported finding severity"):
        _finding(severity="urgent")


def test_normalized_finding_does_not_contain_raw_secret_fields():
    finding = _finding()
    assert "password" not in finding
    assert "password_hash" not in finding
    assert finding["confidence"] is None
    assert finding["observed_at"] is None
