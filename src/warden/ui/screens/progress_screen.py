from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.text import Text

from warden.core.models import Finding
from warden.ui.theme import SEVERITY_STYLES, console


class ProgressScreen:
    def __init__(self, total_plugins: int):
        self._total = total_plugins
        self._phase = ""
        self._task = None
        self.findings_count = 0
        self._progress = Progress(
            SpinnerColumn(),
            TextColumn("{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            TimeElapsedColumn(),
            console=console,
        )

    def __enter__(self) -> "ProgressScreen":
        self._progress.start()
        self._task = self._progress.add_task("Initialisation", total=self._total)
        return self

    def __exit__(self, *exc_info) -> None:
        self._progress.stop()

    def start_phase(self, phase: str) -> None:
        self._phase = phase
        self._progress.update(self._task, description=f"Phase {phase}")

    def plugin_started(self, name: str) -> None:
        self._progress.update(self._task, description=f"{self._phase} › {name}")

    def plugin_done(self, name: str, findings: int) -> None:
        self._progress.advance(self._task)
        self._progress.console.print(
            Text.assemble(("  ✔ ", "success"), f"{name}  ", (f"{findings} finding(s)", "muted"))
        )

    def plugin_skipped(self, name: str, reason: str) -> None:
        self._progress.advance(self._task)
        self._progress.console.print(
            Text.assemble(("  ○ ", "muted"), f"{name}  ", (f"ignoré : {reason}", "muted"))
        )

    def plugin_failed(self, name: str, error: str) -> None:
        self._progress.advance(self._task)
        self._progress.console.print(
            Text.assemble(("  ✘ ", "error"), f"{name}  ", (error, "muted"))
        )

    def finding(self, finding: Finding) -> None:
        self.findings_count += 1
        severity = str(finding.severity)
        style = SEVERITY_STYLES.get(severity, "white")
        self._progress.console.print(
            Text.assemble(("    ● ", style), (f"{severity.upper():<9}", style), finding.title)
        )
