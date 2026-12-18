from rich.text import Text

from warden.core.exceptions import WardenError
from warden.core.plugins.loader import build_registry
from warden.core.settings import ScanConfig
from warden.ui.banner import print_banner
from warden.ui.prompts import UserAbort
from warden.ui.screens.mode_screen import ask_mode
from warden.ui.screens.options_screen import ask_advanced, ask_formats
from warden.ui.screens.plugins_screen import ask_plugins
from warden.ui.screens.summary_screen import confirm_scan
from warden.ui.screens.target_screen import ask_target
from warden.ui.theme import console
from warden.ui.widgets.panels import error_panel, warning_panel


def run_interactive() -> ScanConfig | None:
    print_banner()
    registry, load_report = build_registry()
    if load_report.errors:
        lines = "\n".join(f"{name}: {error}" for name, error in load_report.errors.items())
        console.print(warning_panel(lines, title=f"{len(load_report.errors)} plugin(s) non chargé(s)"))

    try:
        choice = ask_target()
        mode = ask_mode()
        plugin_names = ask_plugins(registry, mode)
        formats = ask_formats()
        config = ScanConfig(
            target=choice.target.url,
            mode=mode,
            plugins=plugin_names,
            include_subdomains=choice.include_subdomains,
            allow_intrusive=any(registry.get(name).intrusive for name in plugin_names),
            verify_tls=choice.verify_tls,
            formats=formats,
        )
        config = ask_advanced(config)
        config.validate()
        if not confirm_scan(config, registry):
            console.print(Text("Scan annulé.", style="muted"))
            return None
    except (UserAbort, KeyboardInterrupt):
        console.print(Text("\nAnnulé.", style="muted"))
        return None
    except WardenError as exc:
        console.print(error_panel(str(exc)))
        return None
    return config
