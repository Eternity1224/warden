import asyncio
import re

from warden.core.context import Context
from warden.core.exceptions import HttpClientError, ScopeViolationError
from warden.core.models import Confidence, Endpoint, Finding, Severity
from warden.core.plugins.base import Plugin
from warden.utils.html_tools import is_static, resolve_reference

MAX_SCRIPTS = 15
MAX_MAPS = 5
MAX_JS = 1_500_000
MAX_ROUTES_PER_SOURCE = 100
MAX_ENDPOINTS = 1000
OWASP_AUTH = "A07:2021 Identification and Authentication Failures"
OWASP_CONFIG = "A05:2021 Security Misconfiguration"

CALLS = (
    (re.compile(r"""\bfetch\(\s*(["'`])([^"'`\s]{1,300})\1"""), None, 2),
    (
        re.compile(
            r"""\baxios\.(get|post|put|delete|patch)\(\s*(["'`])([^"'`\s]{1,300})\2""",
            re.IGNORECASE,
        ),
        1,
        3,
    ),
    (
        re.compile(
            r"""\.open\(\s*(["'])(GET|POST|PUT|DELETE|PATCH)\1\s*,\s*(["'`])([^"'`\s]{1,300})\3""",
            re.IGNORECASE,
        ),
        2,
        4,
    ),
    (re.compile(r"""\$\.(get|post|getJSON)\(\s*(["'`])([^"'`\s]{1,300})\2"""), 1, 3),
    (re.compile(r"""\burl\s*:\s*(["'`])([^"'`\s]{1,300})\1"""), None, 2),
)
ROUTE_RE = re.compile(
    r"""(?<![\w/<.:])(["'`])(/[A-Za-z0-9_\-]{1,40}(?:/[A-Za-z0-9_\-.{}:]{1,60}){0,8}"""
    r"""(?:\?[A-Za-z0-9_\-=&%.{}:]{0,200})?)\1"""
)
ABS_RE = re.compile(r"""https?://[A-Za-z0-9._\-]+(?::\d+)?(?:/[^\s"'`<>\\)\]},;]*)?""")
SOURCEMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")

SECRET_RULES = (
    (
        "Clé d'accès AWS exposée dans le JavaScript",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        Severity.HIGH,
        Confidence.PROBABLE,
    ),
    (
        "Clé privée exposée dans le JavaScript",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        Severity.CRITICAL,
        Confidence.CONFIRMED,
    ),
    (
        "Jeton Slack exposé dans le JavaScript",
        re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}"),
        Severity.HIGH,
        Confidence.PROBABLE,
    ),
    (
        "Jeton GitHub exposé dans le JavaScript",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
        Severity.HIGH,
        Confidence.PROBABLE,
    ),
    (
        "Clé secrète Stripe exposée dans le JavaScript",
        re.compile(r"\bsk_live_[0-9A-Za-z]{24,}\b"),
        Severity.CRITICAL,
        Confidence.PROBABLE,
    ),
    (
        "Clé d'API Google présente dans le JavaScript",
        re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
        Severity.LOW,
        Confidence.TENTATIVE,
    ),
)


def mask(value: str) -> str:
    return f"{value[:4]}**** ({len(value)} caractères)"


def looks_like_route(candidate: str) -> bool:
    path = candidate.split("?")[0]
    if "{" in candidate or len(path) < 3 or not re.search(r"[A-Za-z]", path):
        return False
    return not is_static(path)


def extract_references(text: str) -> list[tuple[str, str, bool]]:
    found: list[tuple[str, str, bool]] = []
    for pattern, method_group, url_group in CALLS:
        for match in pattern.finditer(text):
            method = "GET"
            if method_group is not None:
                method = match.group(method_group).upper()
                if method == "GETJSON":
                    method = "GET"
            found.append((method, match.group(url_group), False))
    for match in ROUTE_RE.finditer(text):
        if looks_like_route(match.group(2)):
            found.append(("GET", match.group(2), True))
    for match in ABS_RE.finditer(text):
        found.append(("GET", match.group(0), True))
    return found


class JsEndpoints(Plugin):
    name = "js_endpoints"
    phase = "crawl"
    description = "Extrait routes d'API et secrets exposés du JavaScript"
    requires = ("pages",)
    after = ("crawler",)

    async def run(self, ctx: Context) -> list[Finding]:
        self._attempts = 0
        self._failures = 0
        self._routes = 0
        findings: list[Finding] = []
        maps: list[str] = []

        urls = list(ctx.data.get("scripts", []))[:MAX_SCRIPTS]
        responses = await asyncio.gather(*(self._fetch(ctx, url) for url in urls))
        for url, response in zip(urls, responses):
            if response is None or response.status_code != 200:
                continue
            text = response.text[:MAX_JS]
            findings.extend(self._scan_source(ctx, ctx.target.url, url, text))
            maps.extend(self._map_urls(ctx, url, text))

        seen_inline: set[int] = set()
        for page in ctx.data["pages"].values():
            for script in page.parsed.inline_scripts:
                digest = hash(script)
                if digest in seen_inline:
                    continue
                seen_inline.add(digest)
                findings.extend(self._scan_source(ctx, page.url, page.url, script))

        if self._attempts and self._failures * 2 >= self._attempts:
            raise HttpClientError(
                f"{self._failures}/{self._attempts} fichiers JavaScript n'ont pas pu être "
                "récupérés : cible injoignable ou limitation de débit"
            )

        findings.extend(await self._check_maps(ctx, maps))
        ctx.data["js_stats"] = {"files": len(urls), "routes": self._routes}
        return findings

    async def _fetch(self, ctx: Context, url: str):
        self._attempts += 1
        try:
            return await ctx.http.get(url)
        except (HttpClientError, ScopeViolationError):
            self._failures += 1
            return None

    def _scan_source(self, ctx: Context, base: str, label: str, text: str) -> list[Finding]:
        endpoint = Endpoint(url=label, source="js")
        seen_urls: set[str] = set()
        seen: set[tuple[str, str]] = set()
        count = 0
        for method, reference, generic in extract_references(text):
            if count >= MAX_ROUTES_PER_SOURCE:
                break
            candidate = self._to_endpoint(ctx, base, method, reference)
            if candidate is None:
                continue
            if generic and candidate.url in seen_urls:
                continue
            signature = (candidate.method, candidate.url)
            if signature in seen:
                continue
            seen.add(signature)
            seen_urls.add(candidate.url)
            count += 1
            if len(ctx.endpoints) < MAX_ENDPOINTS:
                ctx.add_endpoint(candidate)
        self._routes += count
        return self._secrets(endpoint, text, label)

    def _to_endpoint(self, ctx: Context, base: str, method: str, reference: str) -> Endpoint | None:
        if "${" in reference:
            reference = reference.split("${")[0]
        if not reference:
            return None
        url = resolve_reference(base, reference)
        if url is None or is_static(url) or not ctx.scope.is_allowed(url):
            return None
        return Endpoint(url=url, method=method, source="js")

    def _secrets(self, endpoint: Endpoint, text: str, label: str) -> list[Finding]:
        findings: list[Finding] = []
        for title, pattern, severity, confidence in SECRET_RULES:
            match = pattern.search(text)
            if not match:
                continue
            findings.append(
                self.finding(
                    title,
                    severity=severity,
                    confidence=confidence,
                    endpoint=endpoint,
                    description=(
                        "Une valeur ressemblant à un secret est présente dans du code JavaScript "
                        "accessible à tous les visiteurs."
                    ),
                    evidence=f"Source : {label}\nValeur : {mask(match.group(0))}",
                    request=f"GET {endpoint.url}",
                    remediation=(
                        "Retirer le secret du code client, le révoquer, puis en émettre un nouveau. "
                        "Ne jamais embarquer de secret dans du JavaScript public."
                    ),
                    cwe="CWE-798",
                    owasp=OWASP_AUTH,
                )
            )
        return findings

    def _map_urls(self, ctx: Context, script_url: str, text: str) -> list[str]:
        found: list[str] = []
        for match in SOURCEMAP_RE.finditer(text[-2000:]):
            reference = match.group(1)
            if reference.startswith("data:"):
                continue
            resolved = resolve_reference(script_url, reference)
            if resolved and ctx.scope.is_allowed(resolved):
                found.append(resolved)
        return found

    async def _check_maps(self, ctx: Context, maps: list[str]) -> list[Finding]:
        findings: list[Finding] = []
        for map_url in list(dict.fromkeys(maps))[:MAX_MAPS]:
            try:
                response = await ctx.http.get(map_url)
            except (HttpClientError, ScopeViolationError):
                continue
            body = response.text[:50_000]
            if response.status_code != 200 or not body.lstrip().startswith("{"):
                continue
            if '"sources"' not in body:
                continue
            findings.append(
                self.finding(
                    "Source map JavaScript accessible",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    endpoint=Endpoint(url=map_url, source="js"),
                    description=(
                        "Le fichier source map est public : il permet de reconstituer le code "
                        "source d'origine de l'application (noms de fichiers, logique, commentaires)."
                    ),
                    evidence=f"HTTP 200, {len(response.content)} octets, clé « sources » présente",
                    request=f"GET {map_url}",
                    remediation="Ne pas publier les fichiers .map en production, ou en restreindre l'accès.",
                    cwe="CWE-540",
                    owasp=OWASP_CONFIG,
                )
            )
        return findings
