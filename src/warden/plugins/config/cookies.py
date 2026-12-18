import re

from warden.core.context import Context
from warden.core.models import Confidence, Endpoint, Finding, Severity
from warden.core.plugins.base import Plugin

SESSION_RE = re.compile(r"sess|sid|auth|token|jwt|login", re.IGNORECASE)
OWASP = "A05:2021 Security Misconfiguration"


def parse_set_cookie(raw: str) -> tuple[str, list[str], dict[str, str]]:
    parts = [part.strip() for part in raw.split(";")]
    name, _, _ = parts[0].partition("=")
    attributes: dict[str, str] = {}
    for part in parts[1:]:
        key, _, value = part.partition("=")
        attributes[key.strip().lower()] = value.strip()
    return name.strip(), parts[1:], attributes


def mask(name: str, rest: list[str]) -> str:
    return f"Set-Cookie: {name}=****" + "".join(f"; {part}" for part in rest if part)


class Cookies(Plugin):
    name = "cookies"
    phase = "config"
    description = "Vérifie les attributs Secure, HttpOnly et SameSite des cookies"

    async def run(self, ctx: Context) -> list[Finding]:
        response = await ctx.http.get(ctx.target.url)
        endpoint = Endpoint(
            url=str(response.url),
            source="config",
            status_code=response.status_code,
            content_type=response.headers.get("content-type"),
        )
        ctx.add_endpoint(endpoint)

        is_https = response.url.scheme == "https"
        findings: list[Finding] = []

        for raw in response.headers.get_list("set-cookie"):
            name, rest, attributes = parse_set_cookie(raw)
            if not name:
                continue
            sensitive = bool(SESSION_RE.search(name))
            evidence = mask(name, rest)
            samesite = attributes.get("samesite", "").lower()
            issues: list[tuple[str, Severity, str, str]] = []

            if is_https and "secure" not in attributes:
                issues.append(
                    (
                        "Cookie sans attribut Secure",
                        Severity.MEDIUM if sensitive else Severity.LOW,
                        "CWE-614",
                        "Ajouter l'attribut Secure pour que le cookie ne transite jamais en clair.",
                    )
                )
            if "httponly" not in attributes:
                issues.append(
                    (
                        "Cookie sans attribut HttpOnly",
                        Severity.MEDIUM if sensitive else Severity.LOW,
                        "CWE-1004",
                        "Ajouter l'attribut HttpOnly pour interdire la lecture par JavaScript.",
                    )
                )
            if not samesite:
                issues.append(
                    (
                        "Cookie sans attribut SameSite",
                        Severity.LOW if sensitive else Severity.INFO,
                        "CWE-1275",
                        "Définir SameSite=Lax ou SameSite=Strict pour limiter les requêtes inter-sites.",
                    )
                )
            elif samesite == "none" and "secure" not in attributes:
                issues.append(
                    (
                        "Cookie SameSite=None sans attribut Secure",
                        Severity.MEDIUM,
                        "CWE-1275",
                        "SameSite=None exige l'attribut Secure ; sinon, utiliser Lax ou Strict.",
                    )
                )

            for title, severity, cwe, remediation in issues:
                findings.append(
                    self.finding(
                        title,
                        severity=severity,
                        confidence=Confidence.CONFIRMED,
                        endpoint=endpoint,
                        parameter=name,
                        description=(
                            f"Le cookie « {name} » "
                            f"{'ressemble à un cookie de session ' if sensitive else ''}"
                            f"est émis avec des attributs de protection insuffisants."
                        ),
                        evidence=evidence,
                        request=f"GET {endpoint.url}",
                        remediation=remediation,
                        references=["https://owasp.org/www-community/controls/SecureCookieAttribute"],
                        cwe=cwe,
                        owasp=OWASP,
                    )
                )
        return findings
