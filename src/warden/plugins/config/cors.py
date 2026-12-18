from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

from warden.core.context import Context
from warden.core.models import Confidence, Endpoint, Finding, Severity
from warden.core.plugins.base import Plugin
from warden.utils.url_tools import strip_query

MAX_URLS = 8
REFERENCE = "https://portswigger.net/web-security/cors"
OWASP = "A05:2021 Security Misconfiguration"


@dataclass(frozen=True)
class Probe:
    key: str
    title: str
    origin: Callable[[str, str], str]
    with_credentials: Severity
    without_credentials: Severity
    skip_if: tuple[str, ...] = ()
    https_only: bool = False


PROBES = (
    Probe(
        "arbitrary",
        "Origine arbitraire réfléchie par CORS",
        lambda scheme, netloc: "https://evil.example",
        Severity.HIGH,
        Severity.MEDIUM,
    ),
    Probe(
        "null",
        "Origine « null » acceptée par CORS",
        lambda scheme, netloc: "null",
        Severity.HIGH,
        Severity.MEDIUM,
    ),
    Probe(
        "suffix",
        "Validation CORS contournable (domaine de confiance en préfixe)",
        lambda scheme, netloc: f"{scheme}://{netloc}.evil.example",
        Severity.HIGH,
        Severity.MEDIUM,
        skip_if=("arbitrary",),
    ),
    Probe(
        "prefix",
        "Validation CORS contournable (domaine de confiance en suffixe)",
        lambda scheme, netloc: f"{scheme}://evil{netloc}",
        Severity.HIGH,
        Severity.MEDIUM,
        skip_if=("arbitrary",),
    ),
    Probe(
        "downgrade",
        "CORS accepte l'origine HTTP d'un site HTTPS",
        lambda scheme, netloc: f"http://{netloc}",
        Severity.MEDIUM,
        Severity.LOW,
        skip_if=("arbitrary",),
        https_only=True,
    ),
)

REMEDIATION = (
    "Utiliser une liste blanche stricte d'origines (comparaison exacte), ne jamais refléter "
    "l'en-tête Origin tel quel, refuser « null » et ne pas combiner Allow-Credentials avec "
    "une origine dynamique non vérifiée."
)


class Cors(Plugin):
    name = "cors"
    phase = "config"
    description = "Détecte les mauvaises configurations CORS"

    async def run(self, ctx: Context) -> list[Finding]:
        urls: list[str] = []
        seen: set[str] = set()
        candidates = [ctx.target.url] + [
            endpoint.url for endpoint in ctx.endpoints.values() if endpoint.method == "GET"
        ]
        for url in candidates:
            key = strip_query(url)
            if key in seen:
                continue
            seen.add(key)
            urls.append(url)
        findings: list[Finding] = []
        for url in urls[:MAX_URLS]:
            findings.extend(await self._audit(ctx, url))
        return findings

    async def _audit(self, ctx: Context, url: str) -> list[Finding]:
        parts = urlsplit(url)
        reflected: set[str] = set()
        findings: list[Finding] = []

        for probe in PROBES:
            if probe.https_only and parts.scheme != "https":
                continue
            if any(key in reflected for key in probe.skip_if):
                continue

            origin = probe.origin(parts.scheme, parts.netloc)
            response = await ctx.http.get(url, headers={"Origin": origin}, follow_redirects=False)
            allowed = response.headers.get("access-control-allow-origin")
            credentials_header = response.headers.get("access-control-allow-credentials", "")
            credentials = credentials_header.strip().lower() == "true"
            endpoint = Endpoint(
                url=url,
                source="config",
                status_code=response.status_code,
                content_type=response.headers.get("content-type"),
            )
            evidence = (
                f"Origin envoyée : {origin}\n"
                f"Access-Control-Allow-Origin : {allowed}\n"
                f"Access-Control-Allow-Credentials : {credentials_header or '(absent)'}"
            )
            request = f"GET {url}\nOrigin: {origin}"

            if allowed == "*":
                findings.append(
                    self.finding(
                        "CORS ouvert à toutes les origines (*)",
                        severity=Severity.INFO,
                        confidence=Confidence.CONFIRMED,
                        endpoint=endpoint,
                        description=(
                            "Le serveur autorise toutes les origines. Sans cookies ni authentification "
                            "c'est souvent voulu, mais à éviter pour des données non publiques."
                        ),
                        evidence=evidence,
                        request=request,
                        remediation=REMEDIATION,
                        references=[REFERENCE],
                        cwe="CWE-942",
                        owasp=OWASP,
                    )
                )
                break

            if allowed != origin:
                continue

            reflected.add(probe.key)
            severity = probe.with_credentials if credentials else probe.without_credentials
            impact = (
                "avec Access-Control-Allow-Credentials: true, ce qui permet à un site tiers "
                "de lire des réponses authentifiées de l'utilisateur."
                if credentials
                else "sans autoriser les cookies : l'exposition est limitée aux contenus accessibles sans authentification."
            )
            findings.append(
                self.finding(
                    probe.title,
                    severity=severity,
                    confidence=Confidence.CONFIRMED,
                    endpoint=endpoint,
                    description=f"Le serveur renvoie l'origine envoyée {impact}",
                    evidence=evidence,
                    request=request,
                    remediation=REMEDIATION,
                    references=[REFERENCE],
                    cwe="CWE-942",
                    owasp=OWASP,
                )
            )
        return findings
