"""Command-line interface."""

import argparse
import csv
import io
import json
import sys
from pathlib import Path

from cybersentinel_reconx import __version__
from cybersentinel_reconx.engine import ReconEngine
from cybersentinel_reconx.integration import to_integration_report
from cybersentinel_reconx.models import ReconReport


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cs-reconx",
        description="Passive-first domain OSINT reconnaissance.",
        epilog="Only investigate domains you own or are explicitly authorized to assess.",
    )
    parser.add_argument("domain", help="Target DNS domain (not a URL or IP address).")
    parser.add_argument("--timeout", type=float, default=10.0, help="Provider timeout in seconds.")
    parser.add_argument(
        "--no-ct", action="store_true", help="Skip Certificate Transparency lookup."
    )
    parser.add_argument(
        "--no-doh", action="store_true", help="Skip DNS-over-HTTPS record collection."
    )
    parser.add_argument(
        "--format",
        choices=("json", "csv"),
        default="json",
        help="Report format (default: json).",
    )
    parser.add_argument("--output", type=Path, help="Write the report to this file.")
    parser.add_argument(
        "--integration-output", type=Path,
        help="Write an additional normalized CyberSentinel integration JSON report.",
    )
    parser.add_argument(
        "--case-id", help="Optional analyst-assigned case identifier for integration export."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def render_report(report: ReconReport, output_format: str) -> str:
    """Serialize a report as JSON or a source-oriented CSV file."""
    if output_format == "json":
        return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"

    output = io.StringIO(newline="")
    fields = ("target", "generated_at", "tool", "version", "source", "status", "data", "error")
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    for source in report.sources:
        writer.writerow(
            {
                "target": report.target,
                "generated_at": report.generated_at,
                "tool": report.tool,
                "version": report.version,
                "source": source.source,
                "status": source.status,
                "data": json.dumps(source.data, ensure_ascii=False),
                "error": source.error or "",
            }
        )
    return output.getvalue()


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.case_id and not args.integration_output:
        parser.error("--case-id requires --integration-output.")
    if args.integration_output and args.output:
        if args.integration_output.resolve() == args.output.resolve():
            parser.error("--integration-output must differ from --output.")
    try:
        report = ReconEngine(timeout=args.timeout).run(
            args.domain,
            include_ct=not args.no_ct,
            include_doh=not args.no_doh,
        )
    except ValueError as exc:
        parser.error(str(exc))
        return 2

    native_payload = report.to_dict()
    rendered = render_report(report, args.format)
    if args.output:
        try:
            args.output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"Error writing report: {exc}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(rendered)

    if args.integration_output:
        integration_payload = to_integration_report(native_payload, case_id=args.case_id)
        try:
            args.integration_output.write_text(
                json.dumps(integration_payload, indent=2, ensure_ascii=False) + "\\n",
                encoding="utf-8",
            )
        except OSError as exc:
            print(f"Error writing integration report: {exc}", file=sys.stderr)
            return 1

    return 0 if all(item.status == "success" for item in report.sources) else 1


if __name__ == "__main__":
    raise SystemExit(main())
