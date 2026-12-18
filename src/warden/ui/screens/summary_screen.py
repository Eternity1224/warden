from rich.console import Group
from rich.text import Text

from warden.core.plugins.registry import PluginRegistry
from warden.core.settings import ScanConfig
from warden.ui.prompts import ask_confirm
from warden.ui.theme import console
from warden.ui.widgets.panels import info_panel, warning_panel
from warden.ui.widgets.tables import key_value_table, plugins_table


def confirm_scan(config: ScanConfig, registry: PluginRegistry) -> bool:
    plugin_classes = registry.select(names=config.plugins)
    scope = config.build_scope()
    scope_text = ", ".join(scope.allowed)
    if config.include_subdomains:
        scope_text += "  (sous-domaines inclus)"

    rows: list[tuple[str, object]] = [
        ("Cible", config.target),
        ("Périmètre", scope_text),
        ("Mode", config.mode),
        ("Plugins", f"{len(plugin_classes)} sélectionné(s)"),
        ("Débit", f"{config.rate:g} requêtes/s, {config.concurrency} simultanées"),
        ("Timeout", f"{config.timeout:g} s"),
        ("Proxy", config.proxy or "aucun"),
        ("TLS", "vérifié" if config.verify_tls else "non vérifié"),
        ("Formats", ", ".join(config.formats)),
        ("Sortie", str(config.output_dir)),
    ]
    console.print(
        info_panel(
            Group(key_value_table(rows), Text(""), plugins_table(plugin_classes)),
            title="Récapitulatif du scan",
        )
    )

    if not config.verify_tls:
        console.print(
            warning_panel("La vérification du certificat TLS est désactivée.", title="TLS")
        )
    if any(plugin_cls.intrusive for plugin_cls in plugin_classes):
        console.print(
            warning_panel(
                "Des plugins intrusifs sont activés : des charges de test seront envoyées.",
                title="Intrusif",
            )
        )

    return ask_confirm(
        "Je confirme avoir l'autorisation de tester cette cible. Lancer le scan ?",
        default=False,
    )
