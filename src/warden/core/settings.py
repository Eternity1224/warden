from dataclasses import asdict, dataclass, field
from pathlib import Path

from warden.core.exceptions import ConfigError
from warden.core.models import Target
from warden.core.plugins.base import PHASES, Plugin
from warden.core.plugins.registry import PluginRegistry
from warden.core.scope import Scope

MODES = ("full", "passive", "config-only", "custom")
REPORT_FORMATS = ("html", "md", "json", "sarif")
MODE_PHASES = {
    "full": PHASES,
    "passive": ("recon",),
    "config-only": ("config",),
    "custom": PHASES,
}


@dataclass
class ScanConfig:
    target: str
    mode: str = "full"
    plugins: list[str] = field(default_factory=list)
    scope_file: Path | None = None
    include_subdomains: bool = False
    allow_intrusive: bool = False
    rate: float = 10.0
    timeout: float = 10.0
    concurrency: int = 10
    proxy: str | None = None
    verify_tls: bool = True
    formats: list[str] = field(default_factory=lambda: ["html", "json"])
    output_dir: Path = Path("output")

    def validate(self) -> None:
        if self.mode not in MODES:
            raise ConfigError(f"unknown mode '{self.mode}' (expected one of {', '.join(MODES)})")
        if not self.plugins:
            raise ConfigError("no plugin selected")
        unknown = [fmt for fmt in self.formats if fmt not in REPORT_FORMATS]
        if unknown or not self.formats:
            raise ConfigError(
                f"invalid report format {unknown or ''} (expected {', '.join(REPORT_FORMATS)})"
            )
        if self.rate <= 0 or self.timeout <= 0 or self.concurrency < 1:
            raise ConfigError("rate, timeout and concurrency must be positive")

    def build_target(self) -> Target:
        return Target.from_url(self.target)

    def build_scope(self) -> Scope:
        if self.scope_file:
            return Scope.from_file(self.scope_file, include_subdomains=self.include_subdomains)
        return Scope.from_targets(
            [self.build_target().host], include_subdomains=self.include_subdomains
        )

    def to_dict(self) -> dict:
        data = asdict(self)
        data["output_dir"] = str(self.output_dir)
        data["scope_file"] = str(self.scope_file) if self.scope_file else None
        return data


def plugins_for_mode(
    registry: PluginRegistry, mode: str, allow_intrusive: bool = False
) -> list[type[Plugin]]:
    if mode not in MODE_PHASES:
        raise ConfigError(f"unknown mode '{mode}' (expected one of {', '.join(MODES)})")
    return registry.select(phases=MODE_PHASES[mode], allow_intrusive=allow_intrusive)
