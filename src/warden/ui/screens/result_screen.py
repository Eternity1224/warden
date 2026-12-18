from rich import box
from rich.console import Group
from rich.table import Table
from rich.text import Text

from warden.core.result import ScanResult
from warden.core.scheduler import STATUS_FAILED, STATUS_SKIPPED, STATUS_TIMEOUT
from warden.ui.theme import SEVERITY_STYLES, console
from warden.ui.widgets.panels import info_panel, warning_panel
from warden.ui.widgets.tables import key_value_table

MAX_ROWS = 20


def _severity_line(result: ScanResult) -> Text:
    line = Text()
    for severity, count in result.severity_counts().items():
        style = SEVERITY_STYLES[severity] if count else "muted"
        line.append(f" {severity.upper()} {count} ", style=style)
        line.append("  ")
    return line


def _findings_table(result: ScanResult) -> Table:
    table = Table(box=box.SIMPLE_HEAD, header_style="accent", pad_edge=False)
    table.add_column("Sévérité", no_wrap=True)
    table.add_column("Confiance", no_wrap=True)
    table.add_column("Finding")
    table.add_column("Où", overflow="fold")
    for finding in result.findings[:MAX_ROWS]:
        severity = str(finding.severity)
        where = finding.endpoint.url if finding.endpoint else ""
        if finding.parameter:
            where += f"  [{finding.parameter}]"
        table.add_row(
            Text(severity.upper(), style=SEVERITY_STYLES.get(severity, "white")),
            str(finding.confidence),
            finding.title,
            where,
        )
    return table


def show_result(result: ScanResult) -> None:
    skipped = result.outcomes_with_status(STATUS_SKIPPED)
    failed = result.outcomes_with_status(STATUS_FAILED) + result.outcomes_with_status(
        STATUS_TIMEOUT
    )
    executed = len(result.outcomes) - len(skipped) - len(failed)
    technologies = ", ".join(
        f"{name} {version}" if version else name for name, version in result.technologies.items()
    )

    rows: list[tuple[str, object]] = [
        ("Cible", result.target),
        ("Durée", f"{result.duration:.1f} s"),
        ("Requêtes", f"{result.request_count} envoyées, {result.blocked_count} bloquées (hors scope)"),
        ("Plugins", f"{executed} exécutés, {len(skipped)} ignorés, {len(failed)} en erreur"),
        ("Endpoints", len(result.endpoints)),
        ("Technologies", technologies or "aucune détectée"),
        ("Findings", _severity_line(result)),
    ]
    body = [key_value_table(rows)]
    if result.findings:
        body += [Text(""), _findings_table(result)]
        hidden = len(result.findings) - MAX_ROWS
        if hidden > 0:
            body.append(Text(f"... et {hidden} autre(s) dans le rapport.", style="muted"))
    console.print(info_panel(Group(*body), title="Résultat du scan"))

    problems = [f"✘ {o.name}: {o.detail}" for o in failed] + [
        f"○ {o.name}: {o.detail}" for o in skipped
    ]
    if problems:
        console.print(warning_panel("\n".join(problems), title="Plugins non exécutés"))
