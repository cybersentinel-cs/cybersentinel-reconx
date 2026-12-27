"""Typed report models for ReconX."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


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
        return payload
