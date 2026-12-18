import asyncio
import hashlib
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

import httpx

from warden.core.context import Context
from warden.core.exceptions import HttpClientError
from warden.core.models import Confidence, Endpoint, Finding, Severity
from warden.core.plugins.base import Plugin

PATHS_FILE = Path(__file__).resolve().parents[2] / "payloads" / "sensitive_paths.txt"
MAX_BODY = 65536
SOFT_404_TOLERANCE = 0.05
OWASP = "A05:2021 Security Misconfiguration"
DEFAULT_REMEDIATION = (
    "Retirer le fichier du serveur web ou en bloquer l'accès, puis renouveler "
    "les secrets qu'il pouvait contenir."
)


@dataclass(frozen=True)
class Signature:
    path: str
    title: str
    severity: Severity
    pattern: re.Pattern
    cwe: str = "CWE-538"
    remediation: str = DEFAULT_REMEDIATION
    redact: bool = False


@dataclass(frozen=True)
class GenericPath:
    path: str
    severity: Severity
    title: str


@dataclass(frozen=True)
class Reference:
    status: int
    length: int
    digest: str
    content_type: str


def _sig(path, title, severity, pattern, **kwargs) -> Signature:
    return Signature(path, title, severity, re.compile(pattern, re.MULTILINE), **kwargs)


SIGNATURES = (
    _sig("/.git/HEAD", "Dépôt Git exposé", Severity.HIGH, r"^ref:\s*refs/", cwe="CWE-527"),
    _sig("/.git/config", "Configuration Git exposée", Severity.HIGH, r"\[core\]", cwe="CWE-527"),
    _sig("/.env", "Fichier .env exposé", Severity.HIGH, r"^[A-Z][A-Z0-9_]*\s*=", redact=True),
    _sig("/.npmrc", "Fichier .npmrc exposé", Severity.HIGH, r"_authToken|_auth\s*=", redact=True),
    _sig(
        "/.htpasswd",
        "Fichier .htpasswd exposé",
        Severity.HIGH,
        r"^[\w.\-]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|[./A-Za-z0-9]{13})",
        redact=True,
    ),
    _sig(
        "/.ssh/id_rsa",
        "Clé privée SSH exposée",
        Severity.CRITICAL,
        r"BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY",
        redact=True,
    ),
    _sig("/wp-config.php.bak", "Sauvegarde wp-config exposée", Severity.HIGH, r"DB_PASSWORD|DB_NAME", redact=True),
    _sig("/wp-config.php~", "Sauvegarde wp-config exposée", Severity.HIGH, r"DB_PASSWORD|DB_NAME", redact=True),
    _sig("/config.php.bak", "Sauvegarde de configuration exposée", Severity.HIGH, r"<\?php|password", redact=True),
    _sig("/backup.sql", "Dump SQL exposé", Severity.HIGH, r"CREATE TABLE|INSERT INTO|DROP TABLE", redact=True),
    _sig("/dump.sql", "Dump SQL exposé", Severity.HIGH, r"CREATE TABLE|INSERT INTO|DROP TABLE", redact=True),
    _sig("/database.sql", "Dump SQL exposé", Severity.HIGH, r"CREATE TABLE|INSERT INTO|DROP TABLE", redact=True),
    _sig("/backup.zip", "Archive de sauvegarde exposée", Severity.HIGH, r"^PK\x03\x04", redact=True),
    _sig("/WEB-INF/web.xml", "Descripteur WEB-INF exposé", Severity.MEDIUM, r"<web-app"),
    _sig("/phpinfo.php", "Page phpinfo exposée", Severity.MEDIUM, r"PHP Version|phpinfo\(\)", cwe="CWE-200"),
    _sig("/server-status", "Apache server-status exposé", Severity.MEDIUM, r"Apache Server Status", cwe="CWE-200"),
    _sig("/server-info", "Apache server-info exposé", Severity.MEDIUM, r"Apache Server Information", cwe="CWE-200"),
    _sig("/actuator/env", "Spring Actuator /env exposé", Severity.HIGH, r"propertySources|activeProfiles", cwe="CWE-200"),
    _sig("/actuator", "Spring Actuator exposé", Severity.MEDIUM, r'"_links"', cwe="CWE-200"),
    _sig("/error_log", "Journal d'erreurs exposé", Severity.LOW, r"PHP (Warning|Fatal error|Notice)", cwe="CWE-532"),
    _sig("/.idea/workspace.xml", "Dossier .idea exposé", Severity.LOW, r"<project", cwe="CWE-200"),
    _sig("/.DS_Store", "Fichier .DS_Store exposé", Severity.LOW, r"Bud1", cwe="CWE-200"),
    _sig("/swagger.json", "Documentation Swagger exposée", Severity.INFO, r'"swagger"|"openapi"', cwe="CWE-200"),
    _sig("/openapi.json", "Documentation OpenAPI exposée", Severity.INFO, r'"openapi"', cwe="CWE-200"),
    _sig("/v2/api-docs", "Documentation Swagger exposée", Severity.INFO, r'"swagger"|"openapi"', cwe="CWE-200"),
)


def load_generic_paths() -> list[GenericPath]:
    if not PATHS_FILE.is_file():
        return []
    entries: list[GenericPath] = []
    for line in PATHS_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [part.strip() for part in line.split("|")]
        if len(parts) != 3:
            continue
        try:
            entries.append(GenericPath(parts[0], Severity(parts[1]), parts[2]))
        except ValueError:
            continue
    return entries


def _reference_of(response: httpx.Response) -> Reference:
    body = response.content
    return Reference(
        status=response.status_code,
        length=len(body),
        digest=hashlib.sha256(body).hexdigest(),
        content_type=response.headers.get("content-type", "").split(";")[0].strip().lower(),
    )


def _is_soft_404(baseline: Reference | None, candidate: Reference) -> bool:
    if baseline is None or baseline.status != 200 or candidate.status != 200:
        return False
    if candidate.digest == baseline.digest:
        return True
    if candidate.content_type != baseline.content_type:
        return False
    if baseline.length == 0:
        return candidate.length == 0
    return abs(candidate.length - baseline.length) / baseline.length <= SOFT_404_TOLERANCE


class ExposedFiles(Plugin):
    name = "exposed_files"
    phase = "config"
    description = "Cherche des fichiers sensibles et des interfaces exposées"
    after = ("security_headers", "cors", "cookies", "http_methods")

    async def run(self, ctx: Context) -> list[Finding]:
        self._attempts = 0
        self._failures = 0
        baseline = await self._baseline(ctx)
        tasks = [self._check_signature(ctx, signature) for signature in SIGNATURES]
        tasks += [self._check_generic(ctx, baseline, entry) for entry in load_generic_paths()]
        results = await asyncio.gather(*tasks)
        if self._failures * 2 >= self._attempts:
            raise HttpClientError(
                f"{self._failures}/{self._attempts} requêtes ont échoué : "
                "cible injoignable ou limitation de débit par un pare-feu"
            )
        return [finding for finding in results if finding is not None]

    async def _fetch(self, ctx: Context, path: str) -> tuple[str, httpx.Response] | None:
        self._attempts += 1
        url = f"{ctx.target.origin}{path}"
        try:
            response = await ctx.http.get(url, follow_redirects=False)
        except HttpClientError:
            self._failures += 1
            return None
        return url, response

    async def _baseline(self, ctx: Context) -> Reference | None:
        fetched = await self._fetch(ctx, f"/warden-{uuid.uuid4().hex[:12]}")
        if fetched is None:
            return None
        return _reference_of(fetched[1])

    async def _check_signature(self, ctx: Context, signature: Signature) -> Finding | None:
        fetched = await self._fetch(ctx, signature.path)
        if fetched is None:
            return None
        url, response = fetched
        if response.status_code != 200:
            return None
        text = response.content[:MAX_BODY].decode("latin-1")
        if not signature.pattern.search(text):
            return None
        return self._build(
            ctx,
            url,
            response,
            title=signature.title,
            severity=signature.severity,
            confidence=Confidence.CONFIRMED,
            description=f"Le chemin {signature.path} est accessible et son contenu correspond à la signature attendue.",
            cwe=signature.cwe,
            remediation=signature.remediation,
            redact=signature.redact,
        )

    async def _check_generic(
        self, ctx: Context, baseline: Reference | None, entry: GenericPath
    ) -> Finding | None:
        fetched = await self._fetch(ctx, entry.path)
        if fetched is None:
            return None
        url, response = fetched
        if response.status_code != 200:
            return None
        if _is_soft_404(baseline, _reference_of(response)):
            return None
        return self._build(
            ctx,
            url,
            response,
            title=entry.title,
            severity=entry.severity,
            confidence=Confidence.TENTATIVE,
            description=(
                f"Le chemin {entry.path} répond 200 et son contenu diffère de la page d'erreur du site. "
                "À vérifier manuellement."
            ),
            cwe="CWE-200",
            remediation="Restreindre l'accès (authentification, liste d'adresses IP) ou retirer l'interface du serveur public.",
            redact=False,
        )

    def _build(
        self,
        ctx: Context,
        url: str,
        response: httpx.Response,
        title: str,
        severity: Severity,
        confidence: Confidence,
        description: str,
        cwe: str,
        remediation: str,
        redact: bool,
    ) -> Finding:
        endpoint = Endpoint(
            url=url,
            source="exposed_files",
            status_code=response.status_code,
            content_type=response.headers.get("content-type"),
        )
        ctx.add_endpoint(endpoint)
        size = len(response.content)
        if redact:
            evidence = f"HTTP 200, {size} octets, signature reconnue. Contenu volontairement non conservé."
        else:
            snippet = response.content[:300].decode("utf-8", errors="replace")
            evidence = f"HTTP 200, {size} octets\n{snippet}"
        return self.finding(
            title,
            severity=severity,
            confidence=confidence,
            endpoint=endpoint,
            description=description,
            evidence=evidence,
            request=f"GET {url}",
            remediation=remediation,
            cwe=cwe,
            owasp=OWASP,
        )
