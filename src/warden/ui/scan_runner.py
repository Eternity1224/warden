import asyncio

from rich.text import Text

from warden.core.engine import run_scan_async
from warden.core.events import (
    ANY,
    FINDING,
    PHASE_STARTED,
    PLUGIN_FAILED,
    PLUGIN_FINISHED,
    PLUGIN_SKIPPED,
    PLUGIN_STARTED,
    EventBus,
)
from warden.core.exceptions import WardenError
from warden.core.plugins.loader import build_registry
from warden.core.result import ScanResult
from warden.core.settings import ScanConfig
from warden.report.writer import write_reports
from warden.ui.screens.progress_screen import ProgressScreen
from warden.ui.screens.result_screen import show_result
from warden.ui.theme import console
from warden.ui.widgets.panels import error_panel, success_panel


def bind_progress(bus: EventBus, screen: ProgressScreen) -> None:
    def handle(event: str, payload: dict) -> None:
        if event == PHASE_STARTED:
            screen.start_phase(payload["phase"])
        elif event == PLUGIN_STARTED:
            screen.plugin_started(payload["name"])
        elif event == PLUGIN_FINISHED:
            screen.plugin_done(payload["name"], payload["findings"])
        elif event == PLUGIN_SKIPPED:
            screen.plugin_skipped(payload["name"], payload["reason"])
        elif event == PLUGIN_FAILED:
            screen.plugin_failed(payload["name"], payload["error"])
        elif event == FINDING:
            screen.finding(payload["finding"])

    bus.subscribe(ANY, handle)


def run_scan_with_ui(config: ScanConfig) -> ScanResult | None:
    try:
        registry, _ = build_registry()
        total = len(registry.select(names=config.plugins))
        bus = EventBus()
        with ProgressScreen(total) as screen:
            bind_progress(bus, screen)
            result = asyncio.run(run_scan_async(config, registry=registry, bus=bus))
    except KeyboardInterrupt:
        console.print(Text("\nScan interrompu.", style="warning"))
        return None
    except WardenError as exc:
        console.print(error_panel(str(exc)))
        return None

    console.print()
    show_result(result)

    try:
        paths = write_reports(result, config.formats, config.output_dir)
    except (WardenError, OSError) as exc:
        console.print(error_panel(f"Impossible d'écrire le rapport : {exc}"))
    else:
        console.print(
            success_panel("\n".join(str(path) for path in paths), title="Rapports générés")
        )
    return result
