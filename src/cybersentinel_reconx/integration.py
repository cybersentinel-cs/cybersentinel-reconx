"""Utilities for the CyberSentinel normalized finding contract."""

import hashlib
import json
from typing import Any

SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "warning": "medium",
    "medium": "medium",
    "low": "low",
    "info": "info",
    "good": "info",
}

def normalize_finding(
    *,
    source_tool: str,
    source_report_type: str,
    source_finding_type: str,
    title: str,
    description: str,
    severity: str,
    target: str | None = None,
    evidence_ref: str | None = None,
    category: str | None = None,
) -> dict[str, Any]:
    """Return a contract-compliant finding with a stable, non-secret ID."""
    normalized_severity = SEVERITY_MAP.get(severity.lower())
    if normalized_severity is None:
        raise ValueError(f"Unsupported finding severity: {severity}")

    identity = {
        "source_tool": source_tool,
        "source_report_type": source_report_type,
        "source_finding_type": source_finding_type,
        "target": target,
    }
    canonical = json.dumps(
        identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    finding_id = hashlib.sha256(canonical).hexdigest()

    return {
        "finding_id": finding_id,
        "schema_version": "1.0",
        "source_tool": source_tool,
        "source_report_type": source_report_type,
        "source_finding_type": source_finding_type,
        "title": title,
        "description": description,
        "severity": normalized_severity,
        "confidence": None,
        "category": category,
        "target": target,
        "evidence_refs": [evidence_ref] if evidence_ref else [],
        "mitre_attack": [],
        "remediation": None,
        "observed_at": None,
    }



def to_integration_report(
    native_report: dict[str, Any], case_id: str | None = None
) -> dict[str, Any]:
    """Normalize a native ReconX report into CyberSentinel Integration Report v1.0."""
    target = str(native_report.get("target", ""))
    sources = native_report.get("sources", [])
    normalized_findings = native_report.get("normalized_findings", [])
    findings: list[dict[str, Any]] = []

    for item in normalized_findings:
        finding: dict[str, Any] = {
            "rule_id": str(item.get("source_finding_type", "reconx.observation")),
            "title": str(item.get("title", "Reconnaissance observation")),
            "description": str(item.get("description", "")),
            "severity": str(item.get("severity", "unknown")).lower(),
        }
        if item.get("confidence") is not None:
            finding["confidence"] = item["confidence"]
        if target:
            finding["observables"] = [{"type": "domain", "value": target}]
        if item.get("mitre_attack"):
            finding["mitre_attack"] = item["mitre_attack"]
        if item.get("finding_id"):
            finding["source_finding_id"] = item["finding_id"]
        if item.get("category"):
            finding["category"] = item["category"]
        findings.append(finding)

    observables: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add_observable(kind: str, value: Any) -> None:
        if not isinstance(value, str) or not value.strip():
            return
        entry = (kind, value.strip().lower() if kind in {"domain", "hostname"} else value.strip())
        if entry not in seen:
            seen.add(entry)
            observables.append({"type": entry[0], "value": entry[1]})

    add_observable("domain", target)
    source_statuses: list[dict[str, str]] = []
    for source in sources:
        if not isinstance(source, dict):
            continue
        source_name = str(source.get("source", "unknown"))
        source_status = str(source.get("status", "unknown"))
        source_statuses.append({"source": source_name, "status": source_status})
        if source_status != "success":
            continue
        data = source.get("data", {})
        if not isinstance(data, dict):
            continue
        if source_name == "dns":
            for record_type in ("A", "AAAA"):
                for address in data.get(record_type, []):
                    add_observable("ip", address)
        elif source_name == "certificate_transparency":
            for entry in data.get("entries", []):
                if isinstance(entry, dict):
                    add_observable("hostname", entry.get("hostname"))
        elif source_name == "rdap":
            for nameserver in data.get("nameservers", []):
                add_observable("hostname", nameserver)

    succeeded = sum(item["status"] == "success" for item in source_statuses)
    failed = sum(item["status"] == "error" for item in source_statuses)
    report: dict[str, Any] = {
        "schema_version": "1.0",
        "report_type": "reconnaissance",
        "tool": "CyberSentinel ReconX",
        "tool_version": str(native_report.get("version", "0.1.0")),
        "generated_at": native_report["generated_at"],
        "summary": {
            "status": "partial" if failed else "success",
            "source_count": len(source_statuses),
            "sources_succeeded": succeeded,
            "sources_failed": failed,
            "finding_count": len(findings),
            "observable_count": len(observables),
        },
        "findings": findings,
        "observables": observables,
        "provenance": {
            "collection_mode": "passive",
            "sources": source_statuses,
        },
        "data": native_report,
    }
    if case_id:
        report["case_id"] = case_id
    return report
