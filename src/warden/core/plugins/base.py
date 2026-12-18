import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import ClassVar

from warden.core.context import Context
from warden.core.exceptions import PluginLoadError
from warden.core.models import Finding

PHASES = ("recon", "crawl", "config", "vuln")
_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")


@dataclass(frozen=True)
class PluginMeta:
    name: str
    phase: str
    description: str
    requires: tuple[str, ...]
    after: tuple[str, ...]
    intrusive: bool


class Plugin(ABC):
    name: ClassVar[str] = ""
    phase: ClassVar[str] = ""
    description: ClassVar[str] = ""
    requires: ClassVar[tuple[str, ...]] = ()
    after: ClassVar[tuple[str, ...]] = ()
    intrusive: ClassVar[bool] = False

    @abstractmethod
    async def run(self, ctx: Context) -> list[Finding]:
        raise NotImplementedError

    @classmethod
    def validate(cls) -> None:
        if not cls.name or not _NAME_RE.fullmatch(cls.name):
            raise PluginLoadError(
                f"{cls.__name__}: invalid or missing name {cls.name!r} (use lowercase snake_case)"
            )
        if cls.phase not in PHASES:
            raise PluginLoadError(
                f"{cls.__name__}: invalid phase {cls.phase!r} (expected one of {', '.join(PHASES)})"
            )

    @classmethod
    def meta(cls) -> PluginMeta:
        return PluginMeta(
            name=cls.name,
            phase=cls.phase,
            description=cls.description,
            requires=tuple(cls.requires),
            after=tuple(cls.after),
            intrusive=cls.intrusive,
        )

    @classmethod
    def missing_requirements(cls, ctx: Context) -> list[str]:
        return [item for item in cls.requires if not ctx.provides(item)]

    def finding(self, title: str, **kwargs) -> Finding:
        return Finding(plugin=self.name, title=title, **kwargs)
