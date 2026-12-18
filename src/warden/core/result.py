from dataclasses import dataclass, field
from datetime import datetime

from warden.core.models import Endpoint, Finding, Severity
from warden.core.scheduler import PluginOutcome


@dataclass
class ScanResult:
    target: str
    config: dict
    started_at: datetime
    finished_at: datetime
    endpoints: list[Endpoint] = field(default_factory=list)
    technologies: dict[str, str | None] = field(default_factory=dict)
    subdomains: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    outcomes: list[PluginOutcome] = field(default_factory=list)
    request_count: int = 0
    blocked_count: int = 0

    @property
    def duration(self) -> float:
        return (self.finished_at - self.started_at).total_seconds()

    def severity_counts(self) -> dict[str, int]:
        counts = {str(severity): 0 for severity in reversed(list(Severity))}
        for finding in self.findings:
            counts[str(finding.severity)] += 1
        return counts

    def outcomes_with_status(self, status: str) -> list[PluginOutcome]:
        return [outcome for outcome in self.outcomes if outcome.status == status]
