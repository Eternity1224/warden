import hashlib
from datetime import datetime, timezone

from pydantic import BaseModel, Field

from warden.core.models.endpoint import Endpoint
from warden.core.models.severity import Confidence, Severity


class Finding(BaseModel):
    plugin: str
    title: str
    severity: Severity = Severity.INFO
    confidence: Confidence = Confidence.TENTATIVE
    endpoint: Endpoint | None = None
    parameter: str | None = None
    description: str = ""
    evidence: str = ""
    request: str = ""
    response: str = ""
    remediation: str = ""
    references: list[str] = Field(default_factory=list)
    cwe: str | None = None
    owasp: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def fingerprint(self) -> str:
        endpoint_key = self.endpoint.key if self.endpoint else ""
        raw = "|".join([self.plugin, self.title, endpoint_key, self.parameter or ""])
        return hashlib.sha256(raw.encode()).hexdigest()[:16]
