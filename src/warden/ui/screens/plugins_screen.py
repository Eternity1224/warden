from warden.core.plugins.base import PHASES, Plugin
from warden.core.plugins.registry import PluginRegistry
from warden.core.settings import MODE_PHASES
from warden.ui.prompts import Choice, Separator, UserAbort, ask_checkbox, ask_confirm
from warden.ui.theme import console
from warden.ui.widgets.panels import warning_panel


def _title(plugin_cls: type[Plugin]) -> str:
    title = f"{plugin_cls.name:<20} {plugin_cls.description}"
    return f"{title}  ⚠ intrusif" if plugin_cls.intrusive else title


def _build_choices(candidates: list[type[Plugin]], preselect: bool) -> list:
    choices: list = []
    for phase in PHASES:
        group = [plugin_cls for plugin_cls in candidates if plugin_cls.phase == phase]
        if not group:
            continue
        choices.append(Separator(f"── {phase} ──"))
        for plugin_cls in group:
            choices.append(
                Choice(
                    title=_title(plugin_cls),
                    value=plugin_cls.name,
                    checked=preselect and not plugin_cls.intrusive,
                )
            )
    return choices


def _at_least_one(selected: list[str]) -> bool | str:
    return True if selected else "Sélectionne au moins un plugin"


def ask_plugins(registry: PluginRegistry, mode: str) -> list[str]:
    candidates = registry.select(phases=MODE_PHASES[mode], allow_intrusive=True)
    if not candidates:
        console.print(warning_panel("Aucun plugin disponible pour ce mode."))
        raise UserAbort()

    while True:
        choices = _build_choices(candidates, preselect=mode != "custom")
        selected = ask_checkbox("Plugins à exécuter", choices, validate=_at_least_one)
        intrusive = [name for name in selected if registry.get(name).intrusive]
        if not intrusive:
            return selected
        console.print(
            warning_panel(
                "Ces plugins envoient des charges de test à la cible : "
                + ", ".join(intrusive)
                + ".\nN'utilise-les que sur un système pour lequel tu as une autorisation écrite.",
                title="Plugins intrusifs",
            )
        )
        if ask_confirm("Confirmer l'utilisation de ces plugins intrusifs ?", default=False):
            return selected
