import csv
import json

import pytest

from cybersentinel_reconx.cli import main
from cybersentinel_reconx.models import ReconReport, SourceResult


def test_cli_writes_json_report(monkeypatch, tmp_path):
    output = tmp_path / "report.json"
    report = ReconReport(
        target="example.com",
        generated_at="2026-01-01T00:00:00+00:00",
        sources=[SourceResult(source="dns", status="success", data={"A": []})],
    )

    class FakeEngine:
        def __init__(self, timeout):
            assert timeout == 3

        def run(self, domain, include_ct, include_doh):
            assert domain == "example.com"
            assert include_ct is False
            assert include_doh is True
            return report

    monkeypatch.setattr("cybersentinel_reconx.cli.ReconEngine", FakeEngine)
    monkeypatch.setattr(
        "sys.argv",
        ["cs-reconx", "example.com", "--timeout", "3", "--no-ct", "--output", str(output)],
    )

    assert main() == 0
    assert json.loads(output.read_text(encoding="utf-8"))["target"] == "example.com"


def test_cli_writes_csv_report(monkeypatch, tmp_path):
    output = tmp_path / "report.csv"
    report = ReconReport(
        target="example.com",
        generated_at="2026-01-01T00:00:00+00:00",
        sources=[SourceResult(source="dns", status="success", data={"A": ["192.0.2.1"]})],
    )

    class FakeEngine:
        def __init__(self, timeout):
            pass

        def run(self, domain, include_ct, include_doh):
            return report

    monkeypatch.setattr("cybersentinel_reconx.cli.ReconEngine", FakeEngine)
    monkeypatch.setattr(
        "sys.argv",
        ["cs-reconx", "example.com", "--format", "csv", "--output", str(output)],
    )

    assert main() == 0
    with output.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["source"] == "dns"
    assert json.loads(rows[0]["data"])["A"] == ["192.0.2.1"]


def test_cli_returns_nonzero_for_partial_provider_failure(monkeypatch, capsys):
    report = ReconReport(
        target="example.com",
        generated_at="2026-01-01T00:00:00+00:00",
        sources=[SourceResult(source="dns", status="error", error="offline")],
    )

    class FakeEngine:
        def __init__(self, timeout):
            pass

        def run(self, domain, include_ct, include_doh):
            return report

    monkeypatch.setattr("cybersentinel_reconx.cli.ReconEngine", FakeEngine)
    monkeypatch.setattr("sys.argv", ["cs-reconx", "example.com"])
    assert main() == 1
    assert '"status": "error"' in capsys.readouterr().out


def test_cli_rejects_invalid_timeout(monkeypatch):
    monkeypatch.setattr("sys.argv", ["cs-reconx", "example.com", "--timeout", "0"])
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 2


def test_python_module_entrypoint_invokes_cli(monkeypatch):
    import runpy

    monkeypatch.setattr(
        "cybersentinel_reconx.cli.main",
        lambda: 7,
    )
    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("cybersentinel_reconx.__main__", run_name="__main__")
    assert exc_info.value.code == 7



def test_cli_writes_opt_in_integration_report_and_preserves_native_output(
    monkeypatch, tmp_path
):
    native_output = tmp_path / "native.json"
    integration_output = tmp_path / "integration.json"
    report = ReconReport(
        target="example.com",
        generated_at="2026-01-01T00:00:00+00:00",
        sources=[
            SourceResult(
                source="dns", status="success",
                data={"A": ["192.0.2.10"], "AAAA": []},
            ),
            SourceResult(
                source="dns_records", status="success",
                data={
                    "email_security": {
                        "findings": [
                            {"control": "SPF", "status": "warning",
                             "detail": "No SPF TXT record was found."}
                        ]
                    }
                },
            ),
            SourceResult(
                source="certificate_transparency", status="success",
                data={"count": 1, "entries": [{"hostname": "www.example.com"}]},
            ),
        ],
    )

    class FakeEngine:
        def __init__(self, timeout):
            assert timeout == 10.0

        def run(self, domain, include_ct, include_doh):
            assert domain == "example.com"
            assert include_ct is True
            assert include_doh is True
            return report

    monkeypatch.setattr("cybersentinel_reconx.cli.ReconEngine", FakeEngine)
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-reconx", "example.com", "--output", str(native_output),
            "--integration-output", str(integration_output), "--case-id", "CASE-RECON-001",
        ],
    )
    assert main() == 0

    native = json.loads(native_output.read_text(encoding="utf-8"))
    normalized = json.loads(integration_output.read_text(encoding="utf-8"))
    assert native["report_schema_version"] == "1.0"
    assert "schema_version" not in native
    assert normalized["schema_version"] == "1.0"
    assert normalized["report_type"] == "reconnaissance"
    assert normalized["case_id"] == "CASE-RECON-001"
    assert normalized["findings"][0]["rule_id"] == "email_security.spf.warning"
    assert normalized["findings"][0]["severity"] == "medium"
    assert {"type": "domain", "value": "example.com"} in normalized["observables"]
    assert {"type": "ip", "value": "192.0.2.10"} in normalized["observables"]
    assert {"type": "hostname", "value": "www.example.com"} in normalized["observables"]


def test_cli_requires_integration_output_for_case_id(monkeypatch):
    monkeypatch.setattr("sys.argv", ["cs-reconx", "example.com", "--case-id", "CASE-001"])
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 2


def test_cli_rejects_integration_output_overwriting_native_output(monkeypatch, tmp_path):
    output = tmp_path / "same.json"
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-reconx", "example.com", "--output", str(output),
            "--integration-output", str(output),
        ],
    )
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 2
