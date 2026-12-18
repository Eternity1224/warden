from graphlib import CycleError, TopologicalSorter

from warden.core.exceptions import DependencyCycleError, PluginError
from warden.core.plugins.base import PHASES, Plugin


def resolve(plugins: list[type[Plugin]]) -> list[list[type[Plugin]]]:
    by_name = {plugin_cls.name: plugin_cls for plugin_cls in plugins}
    batches: list[list[type[Plugin]]] = []

    for plugin_cls in plugins:
        for dependency in plugin_cls.after:
            target = by_name.get(dependency)
            if target and PHASES.index(target.phase) > PHASES.index(plugin_cls.phase):
                raise PluginError(
                    f"{plugin_cls.name} cannot run after {dependency}: "
                    f"{dependency} belongs to a later phase ({target.phase})"
                )

    for phase in PHASES:
        group = sorted(
            (plugin_cls for plugin_cls in plugins if plugin_cls.phase == phase),
            key=lambda plugin_cls: plugin_cls.name,
        )
        if not group:
            continue
        sorter: TopologicalSorter[str] = TopologicalSorter()
        for plugin_cls in group:
            dependencies = [
                name for name in plugin_cls.after if name in by_name and by_name[name].phase == phase
            ]
            sorter.add(plugin_cls.name, *dependencies)
        try:
            sorter.prepare()
        except CycleError as exc:
            cycle = " -> ".join(exc.args[1])
            raise DependencyCycleError(f"dependency cycle in phase '{phase}': {cycle}") from exc
        while sorter.is_active():
            ready = sorted(sorter.get_ready())
            batches.append([by_name[name] for name in ready])
            sorter.done(*ready)

    return batches


def flatten(batches: list[list[type[Plugin]]]) -> list[type[Plugin]]:
    return [plugin_cls for batch in batches for plugin_cls in batch]
