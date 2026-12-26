"""Lightweight analysis of public email-security DNS records."""

import re
from typing import Any


def analyze_email_security(records: dict[str, Any]) -> dict[str, Any]:
    """Summarize SPF and DMARC posture without claiming full email security."""
    txt_records = records.get("TXT", [])
    dmarc_records = records.get("DMARC", [])
    mx_records = records.get("MX", [])

    normalized_txt = [
        value.strip().strip('"').strip()
        for value in txt_records
        if isinstance(value, str)
    ]
    normalized_dmarc = [
        value.strip().strip('"').strip()
        for value in dmarc_records
        if isinstance(value, str)
    ]
    spf_records = [
        value for value in normalized_txt
        if value.lower().startswith("v=spf1")
    ]
    findings: list[dict[str, str]] = []

    if not mx_records:
        findings.append({
            "control": "MX",
            "status": "info",
            "detail": "No MX records were returned by the selected DNS resolver.",
        })

    if not spf_records:
        findings.append({
            "control": "SPF",
            "status": "warning",
            "detail": "No SPF TXT record was found at the domain apex.",
        })
    elif len(spf_records) > 1:
        findings.append({
            "control": "SPF",
            "status": "high",
            "detail": "Multiple SPF records were found; receivers may treat SPF as invalid.",
        })
    else:
        findings.append({
            "control": "SPF",
            "status": "info",
            "detail": (
                "One SPF record was found. Its mechanisms and DNS-lookup limits "
                "were not evaluated."
            ),
        })

    if not normalized_dmarc:
        findings.append({
            "control": "DMARC",
            "status": "warning",
            "detail": "No DMARC TXT record was found at _dmarc.",
        })
    else:
        record = normalized_dmarc[0]
        match = re.search(r"(?:^|;)\s*p\s*=\s*(none|quarantine|reject)(?:\s*;|$)", record, re.I)
        policy = match.group(1).lower() if match else None
        if policy == "reject":
            status, detail = "good", "DMARC policy is reject."
        elif policy == "quarantine":
            status, detail = "good", "DMARC policy is quarantine."
        elif policy == "none":
            status = "warning"
            detail = (
                "DMARC policy is none; messages are monitored but not "
                "requested for enforcement."
            )
        else:
            status = "warning"
            detail = (
                "A DMARC record exists, but its policy tag could not be "
                "interpreted."
            )
        findings.append({"control": "DMARC", "status": status, "detail": detail})

    return {
        "spf_record_count": len(spf_records),
        "dmarc_record_count": len(normalized_dmarc),
        "dmarc_policy": policy if normalized_dmarc else None,
        "findings": findings,
        "scope_note": "This is a limited DNS posture check, not a complete email-security audit.",
    }
