import asyncio
import ipaddress
import socket
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from warden.core.exceptions import HttpClientError, InvalidTargetError
from warden.core.http.client import HttpClient
from warden.core.models import Target
from warden.core.scope import Scope
from warden.utils.url_tools import is_ip, parse_target

CERT_ERROR_MARKER = "CERTIFICATE_VERIFY_FAILED"


@dataclass
class CheckResult:
    ok: bool
    target: Target | None = None
    message: str = ""
    addresses: list[str] = field(default_factory=list)
    status_code: int | None = None
    server: str | None = None
    redirect: str | None = None
    elapsed: float = 0.0
    tls_error: bool = False


def url_syntax_validator(text: str) -> bool | str:
    try:
        parse_target(text)
    except InvalidTargetError as exc:
        return str(exc)
    return True


def number_validator(minimum: float, maximum: float):
    def validate(text: str) -> bool | str:
        try:
            value = float(text.strip().replace(",", "."))
        except ValueError:
            return "Entre un nombre valide"
        if not minimum <= value <= maximum:
            return f"La valeur doit être comprise entre {minimum:g} et {maximum:g}"
        return True

    return validate


def proxy_validator(text: str) -> bool | str:
    text = text.strip()
    if not text:
        return True
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "Format attendu : http://127.0.0.1:8080"
    try:
        parts.port
    except ValueError:
        return "Port invalide"
    return True


def non_empty_validator(text: str) -> bool | str:
    return True if text.strip() else "Ce champ ne peut pas être vide"


def resolve_host(host: str) -> list[str]:
    if is_ip(host):
        return [host]
    addresses: list[str] = []
    for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP):
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    return addresses


async def _probe(url: str, verify_tls: bool, timeout: float):
    scope = Scope.from_targets([Target.from_url(url).host])
    async with HttpClient(
        scope, rate=0, timeout=timeout, retries=0, verify=verify_tls
    ) as http:
        started = time.monotonic()
        response = await http.get(url, follow_redirects=False)
        return response, time.monotonic() - started


def _error_detail(exc: HttpClientError) -> str:
    cause = exc.__cause__ or exc
    return f"{type(cause).__name__} {cause}".strip()


def validate_url(raw: str, verify_tls: bool = True, timeout: float = 8.0) -> CheckResult:
    try:
        parts = parse_target(raw)
    except InvalidTargetError as exc:
        return CheckResult(ok=False, message=str(exc))

    host = parts.hostname or ""
    try:
        addresses = resolve_host(host)
    except OSError:
        return CheckResult(ok=False, message=f"Impossible de résoudre le domaine « {host} » (DNS).")

    candidates = [parts.geturl()]
    if "://" not in raw.strip() and parts.scheme == "https":
        candidates.append(parts._replace(scheme="http").geturl())

    last_error = ""
    for candidate in candidates:
        try:
            response, elapsed = asyncio.run(_probe(candidate, verify_tls, timeout))
        except HttpClientError as exc:
            detail = _error_detail(exc)
            if CERT_ERROR_MARKER in detail.upper():
                return CheckResult(
                    ok=False,
                    tls_error=True,
                    addresses=addresses,
                    message="Le certificat TLS de la cible n'est pas valide.",
                )
            last_error = detail
            continue
        status = response.status_code
        return CheckResult(
            ok=True,
            target=Target.from_url(candidate),
            addresses=addresses,
            status_code=status,
            server=response.headers.get("server"),
            redirect=response.headers.get("location") if 300 <= status < 400 else None,
            elapsed=elapsed,
        )

    return CheckResult(
        ok=False,
        addresses=addresses,
        message=f"La cible ne répond pas ({last_error[:140]}).",
    )
