from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from warden.core.http.client import HttpClient
from warden.core.models import Endpoint, Finding, Param, ParamLocation, Target
from warden.core.scope import Scope
from warden.utils.url_tools import query_params


@dataclass
class Context:
    target: Target
    scope: Scope
    http: HttpClient
    endpoints: dict[str, Endpoint] = field(default_factory=dict)
    technologies: dict[str, str | None] = field(default_factory=dict)
    subdomains: set[str] = field(default_factory=set)
    findings: dict[str, Finding] = field(default_factory=dict)
    data: dict[str, Any] = field(default_factory=dict)
    executed: list[str] = field(default_factory=list)
    skipped: dict[str, str] = field(default_factory=dict)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def add_endpoint(self, endpoint: Endpoint) -> bool:
        if not self.scope.is_allowed(endpoint.url):
            return False
        for name, value in query_params(endpoint.url):
            endpoint.add_param(
                Param(name=name, location=ParamLocation.QUERY, sample_value=value)
            )
        existing = self.endpoints.get(endpoint.key)
        if existing is None:
            self.endpoints[endpoint.key] = endpoint
            return True
        existing.merge(endpoint)
        return False

    def add_technology(self, name: str, version: str | None = None) -> None:
        if version or name not in self.technologies:
            self.technologies[name] = version

    def add_subdomain(self, host: str) -> bool:
        host = host.strip().lower().rstrip(".")
        if not host or host in self.subdomains:
            return False
        self.subdomains.add(host)
        return True

    def add_finding(self, finding: Finding) -> bool:
        existing = self.findings.get(finding.fingerprint)
        if existing is None:
            self.findings[finding.fingerprint] = finding
            return True
        if (finding.severity, finding.confidence) > (existing.severity, existing.confidence):
            self.findings[finding.fingerprint] = finding
        return False

    def findings_sorted(self) -> list[Finding]:
        return sorted(
            self.findings.values(),
            key=lambda f: (f.severity.rank, f.confidence.rank),
            reverse=True,
        )

    def provides(self, requirement: str) -> bool:
        if requirement == "endpoints":
            return bool(self.endpoints)
        if requirement == "params":
            return any(endpoint.params for endpoint in self.endpoints.values())
        if requirement == "technologies":
            return bool(self.technologies)
        if requirement == "subdomains":
            return bool(self.subdomains)
        if requirement.startswith("tech:"):
            wanted = requirement[5:].lower()
            return wanted in {name.lower() for name in self.technologies}
        return requirement in self.data
