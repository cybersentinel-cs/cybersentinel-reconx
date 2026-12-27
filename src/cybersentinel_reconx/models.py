"""Typed report models for ReconX."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from cybersentinel_reconx.integration import normalize_finding


@dataclass
class SourceResult:
    """A normalized result from one intelligence source."""

    source: str
    status: str
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


@dataclass
class ReconReport:
    """Complete domain reconnaissance report."""

    target: str
    generated_at: str
    sources: list[SourceResult] = field(default_factory=list)
    tool: str = "CyberSentinel ReconX"
    version: str = "0.1.0"

    @classmethod
    def create(cls, target: str) -> "ReconReport":
        """Create a report with a UTC generation timestamp."""
        timestamp = datetime.now(timezone.utc).isoformat()
        return cls(target=target, generated_at=timestamp)

    def to_dict(self) -> dict[str, Any]:
        """Convert the report into the CyberSentinel common report envelope."""
        payload = asdict(self)
        payload["report_schema_version"] = "1.0"
        payload["report_type"] = "reconnaissance"
        normalized_findings = []
        for source in self.sources:
            email_security = source.data.get("email_security", {})
            for index, finding in enumerate(email_security.get("findings", [])):
                control = str(finding.get("control", "unknown")).lower()
                status = str(finding.get("status", "info")).lower()
                normalized_findings.append(
                    normalize_finding(
                        source_tool=self.tool,
                        source_report_type="reconnaissance",
                        source_finding_type=f"email_security.{control}.{status}",
                        title=f"{finding.get('control', 'Security')} posture observation",
                        description=str(finding.get("detail", "")),
                        severity=status,
                        target=self.target,
                        evidence_ref=(
                            f"sources.{source.source}.data.email_security.findings[{index}]"
                        ),
                        category="email_security",
                    )
                )
        payload["normalized_findings"] = normalized_findings
        return payload
