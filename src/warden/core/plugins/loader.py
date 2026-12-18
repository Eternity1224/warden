import importlib
import importlib.util
import inspect
import pkgutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType

from warden.core.exceptions import PluginError
from warden.core.plugins.base import Plugin
from warden.core.plugins.registry import PluginRegistry


@dataclass
class LoadReport:
    loaded: list[str] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)

    def merge(self, other: "LoadReport") -> None:
        self.loaded.extend(other.loaded)
        self.errors.update(other.errors)


def _is_plugin_class(candidate: type, module: ModuleType) -> bool:
    return (
        issubclass(candidate, Plugin)
        and candidate is not Plugin
        and not inspect.isabstract(candidate)
        and candidate.__module__ == module.__name__
    )


def _register_module(registry: PluginRegistry, module: ModuleType, report: LoadReport) -> None:
    for _, candidate in inspect.getmembers(module, inspect.isclass):
        if not _is_plugin_class(candidate, module):
            continue
        key = f"{module.__name__}.{candidate.__name__}"
        try:
            registry.register(candidate)
        except PluginError as exc:
            report.errors[key] = str(exc)
        else:
            report.loaded.append(candidate.name)


def load_builtin(registry: PluginRegistry) -> LoadReport:
    import warden.plugins as root

    report = LoadReport()

    def on_error(name: str) -> None:
        report.errors[name] = repr(sys.exc_info()[1])

    for info in pkgutil.walk_packages(root.__path__, prefix=f"{root.__name__}.", onerror=on_error):
        if info.ispkg or info.name.rsplit(".", 1)[-1].startswith("_"):
            continue
        try:
            module = importlib.import_module(info.name)
        except Exception as exc:
            report.errors[info.name] = f"{type(exc).__name__}: {exc}"
            continue
        _register_module(registry, module, report)
    return report


def load_directory(registry: PluginRegistry, directory: str | Path) -> LoadReport:
    report = LoadReport()
    path = Path(directory)
    if not path.is_dir():
        report.errors[str(path)] = "directory not found"
        return report

    for file in sorted(path.glob("*.py")):
        if file.name.startswith("_"):
            continue
        module_name = f"warden_external_{file.stem}"
        spec = importlib.util.spec_from_file_location(module_name, file)
        if spec is None or spec.loader is None:
            report.errors[str(file)] = "cannot create module spec"
            continue
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        try:
            spec.loader.exec_module(module)
        except Exception as exc:
            sys.modules.pop(module_name, None)
            report.errors[str(file)] = f"{type(exc).__name__}: {exc}"
            continue
        _register_module(registry, module, report)
    return report


def build_registry(
    external_dirs: list[str | Path] | None = None,
) -> tuple[PluginRegistry, LoadReport]:
    registry = PluginRegistry()
    report = load_builtin(registry)
    for directory in external_dirs or []:
        report.merge(load_directory(registry, directory))
    return registry, report
