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
