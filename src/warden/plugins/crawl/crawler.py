import asyncio
import html
import re
from urllib.parse import urljoin, urlsplit

from warden.core.context import Context
from warden.core.exceptions import HttpClientError, ScopeViolationError
from warden.core.models import Confidence, Endpoint, Finding, Severity
from warden.core.plugins.base import Plugin
from warden.utils.html_tools import PageRecord, is_static, parse_html
from warden.utils.url_tools import normalize_url, query_params

MAX_PAGES = 60
MAX_DEPTH = 3
MAX_ENDPOINTS = 1000
MAX_HTML = 500_000
MAX_ROBOTS_PATHS = 30
MAX_SITEMAP_URLS = 100
MAX_SITEMAP_FILES = 3
OWASP = "A05:2021 Security Misconfiguration"

DANGEROUS_RE = re.compile(
    r"log[-_]?out|sign[-_]?out|logoff|delete|remove|unsubscribe|destroy|revoke", re.IGNORECASE
)
ROBOTS_RE = re.compile(r"^(allow|disallow|sitemap)\s*:\s*(\S+)", re.IGNORECASE)
LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
LISTING_RE = re.compile(r"<title>\s*Index of\s+/", re.IGNORECASE)

ERROR_PATTERNS = (
    (
        "Trace d'exécution Python affichée",
        re.compile(r"Traceback \(most recent call last\)"),
        Severity.LOW,
    ),
    (
        "Erreur PHP affichée dans la page",
        re.compile(
            r"(?:Fatal error|Parse error|Warning|Notice): [^\n<]{3,200} in "
            r"(?:/|[A-Za-z]:\\)[^\n<]{1,200} on line \d+",
            re.IGNORECASE,
        ),
        Severity.LOW,
    ),
    (
        "Trace d'exécution Java affichée",
        re.compile(r"\bat [\w$.]{3,}\([\w$]+\.java:\d+\)"),
        Severity.LOW,
    ),
    (
        "Page d'erreur ASP.NET détaillée",
        re.compile(r"Server Error in '[^']*' Application"),
        Severity.LOW,
    ),
    (
        "Erreur SQL affichée dans la page",
        re.compile(
            r"You have an error in your SQL syntax|ORA-\d{5}|SQLSTATE\[[0-9A-Z]+\]|"
            r"Unclosed quotation mark",
            re.IGNORECASE,
        ),
        Severity.MEDIUM,
    ),
)


def crawl_key(url: str) -> str:
    parts = urlsplit(url)
    names = sorted({name for name, _ in query_params(url)})
    return f"{parts.netloc}{parts.path}?{','.join(names)}"


class Crawler(Plugin):
    name = "crawler"
    phase = "crawl"
    description = "Explore le site (liens, robots.txt, sitemap) et cartographie les endpoints"

    async def run(self, ctx: Context) -> list[Finding]:
        self._ok = 0
        self._failed = 0
        pages: dict[str, PageRecord] = {}
        scripts: dict[str, None] = {}
        visited: set[str] = set()
        findings: list[Finding] = []

        frontier = await self._seeds(ctx)
        depth = 0
        while frontier and depth <= MAX_DEPTH and len(visited) < MAX_PAGES:
            batch: list[str] = []
            for url in frontier:
                key = crawl_key(url)
                if key in visited:
                    continue
                if len(visited) >= MAX_PAGES:
                    break
                visited.add(key)
                batch.append(url)
            responses = await asyncio.gather(*(self._get(ctx, url) for url in batch))
            discovered: list[str] = []
            for response in responses:
                if response is None:
                    continue
                discovered.extend(
                    self._handle(ctx, response, depth, visited, pages, scripts, findings)
                )
            frontier = list(dict.fromkeys(discovered))
            depth += 1

        if self._ok == 0:
            raise HttpClientError(
                "aucune page n'a pu être récupérée : cible injoignable "
                "ou limitation de débit par un pare-feu"
            )
        if pages:
            ctx.data["pages"] = pages
        if scripts:
            ctx.data["scripts"] = list(scripts)
        ctx.data["crawl_stats"] = {
            "fetched": self._ok,
            "failed": self._failed,
            "pages": len(pages),
            "scripts": len(scripts),
        }
        return findings

    async def _get(self, ctx: Context, url: str):
        try:
            response = await ctx.http.get(url)
        except (HttpClientError, ScopeViolationError):
            self._failed += 1
            return None
        self._ok += 1
        return response

    async def _text(self, ctx: Context, url: str) -> str | None:
        try:
            response = await ctx.http.get(url)
        except (HttpClientError, ScopeViolationError):
            return None
        if response.status_code != 200:
            return None
        return response.text[:MAX_HTML]

    async def _seeds(self, ctx: Context) -> list[str]:
        origin = ctx.target.origin
        seeds = [ctx.target.url]
        sitemaps = [f"{origin}/sitemap.xml"]
        paths: list[str] = []

        robots = await self._text(ctx, f"{origin}/robots.txt")
        if robots:
            for line in robots.splitlines():
                match = ROBOTS_RE.match(line.strip())
                if not match:
                    continue
                kind, value = match.group(1).lower(), match.group(2)
                if kind == "sitemap":
                    if ctx.scope.is_allowed(value):
                        sitemaps.append(value)
                elif value.startswith("/") and len(value) > 1 and not any(c in value for c in "*$"):
                    paths.append(urljoin(origin, value))

        for url in list(dict.fromkeys(paths))[:MAX_ROBOTS_PATHS]:
            if is_static(url):
                continue
            ctx.add_endpoint(Endpoint(url=url, source="robots"))
            if not DANGEROUS_RE.search(urlsplit(url).path):
                seeds.append(url)

        seeds.extend(await self._sitemap_urls(ctx, sitemaps))
        return list(dict.fromkeys(seeds))

    async def _sitemap_urls(self, ctx: Context, queue: list[str]) -> list[str]:
        urls: list[str] = []
        pending = list(dict.fromkeys(queue))
        fetched = 0
        while pending and fetched < MAX_SITEMAP_FILES:
            current = pending.pop(0)
            fetched += 1
            body = await self._text(ctx, current)
            if not body:
                continue
            for raw in LOC_RE.findall(body):
                location = html.unescape(raw)
                if not ctx.scope.is_allowed(location):
                    continue
                if location.lower().split("?")[0].endswith(".xml"):
                    pending.append(location)
                elif len(urls) < MAX_SITEMAP_URLS and not is_static(location):
                    urls.append(normalize_url(location))
        return urls

    def _handle(self, ctx, response, depth, visited, pages, scripts, findings) -> list[str]:
        final = normalize_url(str(response.url))
        visited.add(crawl_key(final))
        content_type = response.headers.get("content-type", "")
        endpoint = Endpoint(
            url=final,
            status_code=response.status_code,
            content_type=content_type or None,
            source="crawl",
        )
        ctx.add_endpoint(endpoint)

        if 300 <= response.status_code < 400:
            return []
        if content_type and "html" not in content_type.lower():
            return []
        text = response.text[:MAX_HTML]
        if not content_type and not text.lstrip().startswith("<"):
            return []

        findings.extend(self._analyze(endpoint, response, text))
        parsed = parse_html(text, final)
        pages[final] = PageRecord(final, response.status_code, content_type, parsed)

        for source in parsed.scripts:
            if ctx.scope.is_allowed(source):
                scripts[source] = None

        found: list[str] = []
        for link in parsed.links:
            if is_static(link) or not ctx.scope.is_allowed(link):
                continue
            if len(ctx.endpoints) < MAX_ENDPOINTS:
                ctx.add_endpoint(Endpoint(url=link, source="crawl"))
            if (
                depth < MAX_DEPTH
                and not DANGEROUS_RE.search(urlsplit(link).path)
                and crawl_key(link) not in visited
            ):
                found.append(link)
        return found

    def _analyze(self, endpoint: Endpoint, response, text: str) -> list[Finding]:
        findings: list[Finding] = []
        request = f"GET {endpoint.url}"

        listing = LISTING_RE.search(text)
        if listing:
            snippet = " ".join(text[listing.start() : listing.start() + 120].split())
            findings.append(
                self.finding(
                    "Listage de répertoire activé",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    endpoint=endpoint,
                    description=(
                        "Le serveur affiche le contenu d'un répertoire, ce qui peut révéler "
                        "des fichiers qui ne sont pas destinés au public."
                    ),
                    evidence=f"HTTP {response.status_code}\n{snippet}",
                    request=request,
                    remediation=(
                        "Désactiver l'indexation des répertoires "
                        "(Options -Indexes sous Apache, autoindex off sous nginx)."
                    ),
                    cwe="CWE-548",
                    owasp=OWASP,
                )
            )

        for title, pattern, severity in ERROR_PATTERNS:
            match = pattern.search(text)
            if not match:
                continue
            snippet = " ".join(match.group(0).split())[:200]
            findings.append(
                self.finding(
                    title,
                    severity=severity,
                    confidence=Confidence.PROBABLE,
                    endpoint=endpoint,
                    description=(
                        "La page affiche un message d'erreur technique qui révèle des détails "
                        "d'implémentation (chemins, versions, requêtes)."
                    ),
                    evidence=f"HTTP {response.status_code}\n{snippet}",
                    request=request,
                    remediation=(
                        "Désactiver l'affichage des erreurs en production "
                        "(display_errors=Off, mode debug désactivé) et les journaliser côté serveur."
                    ),
                    cwe="CWE-209",
                    owasp=OWASP,
                )
            )
        return findings
