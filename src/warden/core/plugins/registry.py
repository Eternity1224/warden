from collections.abc import Iterable, Iterator

from warden.core.exceptions import PluginError, PluginLoadError
from warden.core.plugins.base import PHASES, Plugin


def _sort_key(plugin_cls: type[Plugin]) -> tuple[int, str]:
    return (PHASES.index(plugin_cls.phase), plugin_cls.name)


class PluginRegistry:
    def __init__(self) -> None:
        self._plugins: dict[str, type[Plugin]] = {}

    def __len__(self) -> int:
        return len(self._plugins)

    def __contains__(self, name: object) -> bool:
        return name in self._plugins

    def __iter__(self) -> Iterator[type[Plugin]]:
        return iter(self.all())

    def register(self, plugin_cls: type[Plugin]) -> None:
        plugin_cls.validate()
        existing = self._plugins.get(plugin_cls.name)
        if existing is plugin_cls:
            return
        if existing is not None:
            raise PluginLoadError(
                f"duplicate plugin name '{plugin_cls.name}' "
                f"({existing.__module__} and {plugin_cls.__module__})"
            )
        self._plugins[plugin_cls.name] = plugin_cls

    def get(self, name: str) -> type[Plugin]:
        try:
            return self._plugins[name.strip().lower()]
        except KeyError:
            raise PluginError(f"unknown plugin: {name}") from None

    def names(self) -> list[str]:
        return [plugin_cls.name for plugin_cls in self.all()]

    def all(self) -> list[type[Plugin]]:
        return sorted(self._plugins.values(), key=_sort_key)

    def by_phase(self, phase: str) -> list[type[Plugin]]:
        return [plugin_cls for plugin_cls in self.all() if plugin_cls.phase == phase]

    def select(
        self,
        names: Iterable[str] | None = None,
        phases: Iterable[str] | None = None,
        allow_intrusive: bool = False,
    ) -> list[type[Plugin]]:
        if names is not None:
            unique = {self.get(name) for name in names}
            return sorted(unique, key=_sort_key)
        selected = self.all()
        if phases is not None:
            wanted = set(phases)
            unknown = wanted - set(PHASES)
            if unknown:
                raise PluginError(f"unknown phase: {', '.join(sorted(unknown))}")
            selected = [plugin_cls for plugin_cls in selected if plugin_cls.phase in wanted]
        if not allow_intrusive:
            selected = [plugin_cls for plugin_cls in selected if not plugin_cls.intrusive]
        return selected
