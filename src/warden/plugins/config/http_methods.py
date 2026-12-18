import uuid

from warden.core.context import Context
from warden.core.exceptions import HttpClientError
from warden.core.models import Confidence, Endpoint, Finding, Severity
from warden.core.plugins.base import Plugin

OWASP = "A05:2021 Security Misconfiguration"
RISKY_METHODS = {
    "PUT": (Severity.MEDIUM, "Méthode PUT annoncée par le serveur"),
    "DELETE": (Severity.MEDIUM, "Méthode DELETE annoncée par le serveur"),
    "CONNECT": (Severity.LOW, "Méthode CONNECT annoncée par le serveur"),
}


class HttpMethods(Plugin):
    name = "http_methods"
    phase = "config"
    description = "Détecte les méthodes HTTP dangereuses (PUT, DELETE, TRACE)"

    async def run(self, ctx: Context) -> list[Finding]:
        url = ctx.target.url
        endpoint = Endpoint(url=url, source="config")
        findings: list[Finding] = []

        options = await ctx.http.options(url, follow_redirects=False)
        allow = options.headers.get("allow", "")
        methods = {item.strip().upper() for item in allow.split(",") if item.strip()}
        dump = f"HTTP {options.status_code}\nAllow: {allow or '(absent)'}"

        for method, (severity, title) in RISKY_METHODS.items():
            if method not in methods:
                continue
            findings.append(
                self.finding(
                    title,
                    severity=severity,
                    confidence=Confidence.TENTATIVE,
                    endpoint=endpoint,
                    description=(
                        f"L'en-tête Allow annonce {method}. La méthode n'a pas été testée activement : "
                        "à vérifier manuellement sur un environnement autorisé."
                    ),
                    evidence=f"Allow: {allow}",
                    request=f"OPTIONS {url}",
                    response=dump,
                    remediation=f"Désactiver {method} si l'application n'en a pas besoin.",
                    cwe="CWE-650",
                    owasp=OWASP,
                )
            )

        token = uuid.uuid4().hex
        try:
            trace = await ctx.http.request(
                "TRACE", url, headers={"X-Warden-Probe": token}, follow_redirects=False
            )
        except HttpClientError:
            trace = None

        if trace is not None and trace.status_code == 200 and token in trace.text:
            findings.append(
                self.finding(
                    "Méthode HTTP TRACE activée",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    endpoint=endpoint,
                    description=(
                        "Le serveur renvoie la requête reçue (en-têtes inclus). Combinée à d'autres "
                        "failles, TRACE peut faciliter le vol d'en-têtes sensibles."
                    ),
                    evidence=f"L'en-tête X-Warden-Probe envoyé a été retrouvé dans la réponse ({token[:8]}...).",
                    request=f"TRACE {url}\nX-Warden-Probe: {token}",
                    remediation="Désactiver TRACE (TraceEnable Off sous Apache, équivalent ailleurs).",
                    cwe="CWE-16",
                    owasp=OWASP,
                )
            )
        return findings
