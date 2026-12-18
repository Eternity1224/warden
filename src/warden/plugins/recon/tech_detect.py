import re

from warden.core.context import Context
from warden.core.models import Confidence, Endpoint, Finding, Severity
from warden.core.plugins.base import Plugin

HEADER_SOURCES = ("server", "x-powered-by", "x-aspnet-version", "x-generator")
GENERATOR_RE = re.compile(
    r"""<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']""", re.IGNORECASE
)
TOKEN_RE = re.compile(r"([^/\s]+)(?:/(\S+))?")
GENERATOR_VERSION_RE = re.compile(r"^([A-Za-z][\w .\-]*?)\s+(\d[\w.\-]*)$")


class TechDetect(Plugin):
    name = "tech_detect"
    phase = "recon"
    description = "Identifie le serveur, le framework et le CMS visibles"

    async def run(self, ctx: Context) -> list[Finding]:
        response = await ctx.http.get(ctx.target.url)
        endpoint = Endpoint(
            url=str(response.url),
            source="recon",
            status_code=response.status_code,
            content_type=response.headers.get("content-type"),
        )
        ctx.add_endpoint(endpoint)

        detected: dict[str, str | None] = {}
        evidence: list[str] = []

        for header in HEADER_SOURCES:
            value = response.headers.get(header)
            if not value:
                continue
            evidence.append(f"{header}: {value}")
            match = TOKEN_RE.match(value)
            if match:
                detected[match.group(1)] = match.group(2)

        generator = GENERATOR_RE.search(response.text[:200_000])
        if generator:
            content = generator.group(1).strip()
            evidence.append(f'meta generator: {content}')
            versioned = GENERATOR_VERSION_RE.match(content)
            if versioned:
                detected[versioned.group(1).strip()] = versioned.group(2)
            else:
                detected[content] = None

        if not detected:
            return []

        for name, version in detected.items():
            ctx.add_technology(name, version)

        exposed = any(version for version in detected.values())
        listing = ", ".join(f"{name} {version}" if version else name for name, version in detected.items())
        return [
            self.finding(
                "Technologies détectées",
                severity=Severity.LOW if exposed else Severity.INFO,
                confidence=Confidence.CONFIRMED,
                endpoint=endpoint,
                description=f"Technologies identifiées : {listing}.",
                evidence="\n".join(evidence),
                request=f"GET {endpoint.url}",
                remediation="Masquer les numéros de version dans les en-têtes et les balises publiques.",
                cwe="CWE-200",
                owasp="A05:2021 Security Misconfiguration",
            )
        ]
