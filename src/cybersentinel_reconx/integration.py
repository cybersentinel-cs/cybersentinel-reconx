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
