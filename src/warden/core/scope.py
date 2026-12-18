import ipaddress
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from warden.core.exceptions import ConfigError, ScopeViolationError
from warden.utils.url_tools import ALLOWED_SCHEMES, extract_host


@dataclass(frozen=True)
class _Rule:
    raw: str
    pattern: str
    wildcard: bool = False
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None

    def matches(self, host: str, include_subdomains: bool) -> bool:
        if self.network is not None:
            try:
                return ipaddress.ip_address(host) in self.network
            except ValueError:
                return False
        if self.wildcard:
            return host.endswith(f".{self.pattern}")
        if host == self.pattern:
            return True
        return include_subdomains and host.endswith(f".{self.pattern}")


def _parse_rule(text: str) -> _Rule:
    raw = text.strip().lower().rstrip(".")
    if not raw:
        raise ConfigError("empty scope rule")
    try:
        network = ipaddress.ip_network(raw, strict=False)
        return _Rule(raw=raw, pattern=raw, network=network)
    except ValueError:
        pass
    if raw.startswith("*."):
        return _Rule(raw=raw, pattern=raw[2:], wildcard=True)
    host = extract_host(raw)
    if not host:
        raise ConfigError(f"invalid scope rule: {text!r}")
    return _Rule(raw=raw, pattern=host)


class Scope:
    def __init__(
        self,
        allowed: list[str] | None = None,
        excluded: list[str] | None = None,
        include_subdomains: bool = False,
    ):
        self.include_subdomains = include_subdomains
        self._allowed: list[_Rule] = []
        self._excluded: list[_Rule] = []
        for item in allowed or []:
            self.add_allowed(item)
        for item in excluded or []:
            self.add_excluded(item)

    @classmethod
    def from_targets(cls, targets: list[str], include_subdomains: bool = False) -> "Scope":
        return cls(allowed=targets, include_subdomains=include_subdomains)

    @classmethod
    def from_file(cls, path: str | Path, include_subdomains: bool = False) -> "Scope":
        file_path = Path(path)
        if not file_path.is_file():
            raise ConfigError(f"scope file not found: {file_path}")
        scope = cls(include_subdomains=include_subdomains)
        for line in file_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("!"):
                scope.add_excluded(line[1:])
            else:
                scope.add_allowed(line)
        return scope

    @property
    def allowed(self) -> list[str]:
        return [rule.raw for rule in self._allowed]

    @property
    def excluded(self) -> list[str]:
        return [rule.raw for rule in self._excluded]

    def add_allowed(self, entry: str) -> None:
        rule = _parse_rule(entry)
        if rule not in self._allowed:
            self._allowed.append(rule)

    def add_excluded(self, entry: str) -> None:
        rule = _parse_rule(entry)
        if rule not in self._excluded:
            self._excluded.append(rule)

    def is_allowed(self, target: str) -> bool:
        if "://" in target:
            try:
                if urlsplit(target).scheme.lower() not in ALLOWED_SCHEMES:
                    return False
            except ValueError:
                return False
        host = extract_host(target)
        if not host:
            return False
        if not self._allowed:
            return False
        if any(rule.matches(host, self.include_subdomains) for rule in self._excluded):
            return False
        return any(rule.matches(host, self.include_subdomains) for rule in self._allowed)

    def ensure(self, target: str) -> None:
        if not self._allowed:
            raise ScopeViolationError(target, "no scope defined")
        if not self.is_allowed(target):
            raise ScopeViolationError(target)
