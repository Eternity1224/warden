from collections.abc import Callable
from dataclasses import dataclass

import httpx

from warden.core.context import Context
from warden.core.models import Confidence, Endpoint, Finding, Severity
from warden.core.plugins.base import Plugin

REFERENCE = "https://owasp.org/www-project-secure-headers/"


@dataclass(frozen=True)
class HeaderRule:
    header: str
    title: str
    severity: Severity
    cwe: str
    remediation: str
    satisfied: Callable[[httpx.Headers], bool]
    https_only: bool = False


RULES = (
    HeaderRule(
        header="Content-Security-Policy",
        title="En-tête Content-Security-Policy absent",
        severity=Severity.MEDIUM,
        cwe="CWE-693",
        remediation="Définir une politique restrictive, par exemple default-src 'self'.",
        satisfied=lambda h: "content-security-policy" in h,
    ),
    HeaderRule(
        header="Strict-Transport-Security",
        title="En-tête Strict-Transport-Security absent",
        severity=Severity.MEDIUM,
        cwe="CWE-319",
        remediation="Ajouter Strict-Transport-Security: max-age=31536000; includeSubDomains.",
        satisfied=lambda h: "strict-transport-security" in h,
        https_only=True,
    ),
    HeaderRule(
        header="X-Content-Type-Options",
        title="En-tête X-Content-Type-Options absent ou invalide",
        severity=Severity.LOW,
        cwe="CWE-693",
        remediation="Ajouter X-Content-Type-Options: nosniff.",
        satisfied=lambda h: h.get("x-content-type-options", "").lower() == "nosniff",
    ),
    HeaderRule(
        header="X-Frame-Options",
        title="Protection contre le clickjacking absente",
        severity=Severity.LOW,
        cwe="CWE-1021",
        remediation="Ajouter X-Frame-Options: DENY ou la directive CSP frame-ancestors.",
        satisfied=lambda h: "x-frame-options" in h
        or "frame-ancestors" in h.get("content-security-policy", "").lower(),
    ),
    HeaderRule(
        header="Referrer-Policy",
        title="En-tête Referrer-Policy absent",
        severity=Severity.LOW,
        cwe="CWE-200",
        remediation="Ajouter Referrer-Policy: strict-origin-when-cross-origin.",
        satisfied=lambda h: "referrer-policy" in h,
    ),
    HeaderRule(
        header="Permissions-Policy",
        title="En-tête Permissions-Policy absent",
        severity=Severity.INFO,
        cwe="CWE-693",
        remediation="Restreindre les fonctionnalités du navigateur inutiles (caméra, micro, géolocalisation).",
        satisfied=lambda h: "permissions-policy" in h,
    ),
)


class SecurityHeaders(Plugin):
    name = "security_headers"
    phase = "config"
    description = "Vérifie les en-têtes de sécurité HTTP"

    async def run(self, ctx: Context) -> list[Finding]:
        response = await ctx.http.get(ctx.target.url)
        endpoint = Endpoint(
            url=str(response.url),
            source="config",
            status_code=response.status_code,
            content_type=response.headers.get("content-type"),
        )
        ctx.add_endpoint(endpoint)

        dump = f"HTTP {response.status_code}\n" + "\n".join(
            f"{key}: {value}" for key, value in response.headers.items()
        )
        is_https = response.url.scheme == "https"
        findings: list[Finding] = []

        for rule in RULES:
            if rule.https_only and not is_https:
                continue
            if rule.satisfied(response.headers):
                continue
            findings.append(
                self.finding(
                    rule.title,
                    severity=rule.severity,
                    confidence=Confidence.CONFIRMED,
                    endpoint=endpoint,
                    description=f"La réponse ne contient pas l'en-tête {rule.header} attendu.",
                    evidence=f"{rule.header} absent de la réponse",
                    request=f"GET {endpoint.url}",
                    response=dump,
                    remediation=rule.remediation,
                    references=[REFERENCE],
                    cwe=rule.cwe,
                    owasp="A05:2021 Security Misconfiguration",
                )
            )
        return findings
