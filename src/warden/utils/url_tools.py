import ipaddress
import re
from urllib.parse import SplitResult, parse_qsl, urljoin, urlsplit, urlunsplit

from warden.core.exceptions import InvalidTargetError

ALLOWED_SCHEMES = ("http", "https")
DEFAULT_PORTS = {"http": 80, "https": 443}
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def default_port(scheme: str) -> int:
    return DEFAULT_PORTS.get(scheme.lower(), 0)


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_valid_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    if is_ip(host):
        return True
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    labels = ascii_host.lower().rstrip(".").split(".")
    return all(_LABEL_RE.match(label) for label in labels)


def ensure_scheme(raw: str, default: str = "https") -> str:
    raw = raw.strip()
    if "://" in raw:
        return raw
    return f"{default}://{raw.lstrip('/')}"


def parse_target(raw: str) -> SplitResult:
    if raw is None or not raw.strip():
        raise InvalidTargetError("empty URL")
    candidate = ensure_scheme(raw)
    if re.search(r"\s", candidate):
        raise InvalidTargetError("URL must not contain whitespace")
    try:
        parts = urlsplit(candidate)
        port = parts.port
    except ValueError as exc:
        raise InvalidTargetError(f"malformed URL: {exc}") from exc
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise InvalidTargetError(f"unsupported scheme '{scheme}' (use http or https)")
    host = (parts.hostname or "").lower()
    if not host:
        raise InvalidTargetError("missing host")
    if parts.username or parts.password:
        raise InvalidTargetError("credentials in URL are not accepted")
    if not is_valid_hostname(host):
        raise InvalidTargetError(f"invalid host '{host}'")
    if port is not None and not 1 <= port <= 65535:
        raise InvalidTargetError(f"invalid port {port}")
    netloc_host = f"[{host}]" if ":" in host else host
    netloc = f"{netloc_host}:{port}" if port else netloc_host
    return parts._replace(scheme=scheme, netloc=netloc, fragment="", path=parts.path or "/")


def extract_host(value: str) -> str | None:
    value = value.strip()
    if not value:
        return None
    if "://" not in value:
        value = f"//{value}"
    try:
        host = urlsplit(value).hostname
    except ValueError:
        return None
    return host.lower().rstrip(".") if host else None


def normalize_url(url: str) -> str:
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    netloc_host = f"[{host}]" if ":" in host else host
    try:
        port = parts.port
    except ValueError:
        port = None
    if port and port != default_port(scheme):
        netloc = f"{netloc_host}:{port}"
    else:
        netloc = netloc_host
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def strip_query(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def origin_of(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, "", "", ""))


def same_origin(first: str, second: str) -> bool:
    return origin_of(normalize_url(first)) == origin_of(normalize_url(second))


def resolve_url(base: str, href: str) -> str:
    return normalize_url(urljoin(base, href))


def query_params(url: str) -> list[tuple[str, str]]:
    return parse_qsl(urlsplit(url).query, keep_blank_values=True)
