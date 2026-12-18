import json
from pathlib import Path
from typing import Optional

import typer
from rich.syntax import Syntax

from warden import __version__
from warden.core.exceptions import ScopeViolationError, WardenError
from warden.core.plugins.loader import build_registry
from warden.core.settings import ScanConfig, plugins_for_mode
from warden.report.writer import load_report, write_report_dict
from warden.ui.interactive import run_interactive
from warden.ui.theme import console
from warden.ui.widgets.panels import error_panel, warning_panel
from warden.ui.widgets.tables import plugins_table
from warden.utils.url_tools import parse_target

app = typer.Typer(
    add_completion=False,
    help="WARDEN - Web Application Recon & Detection Engine",
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"warden {__version__}")
        raise typer.Exit()
def _launch(config: ScanConfig) -> None:
    from warden.ui.scan_runner import run_scan_with_ui

    run_scan_with_ui(config)

def _run_interactive() -> None:
    config = run_interactive()
    if config is not None:
        _launch(config)


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True, help="Affiche la version."
    ),
) -> None:
    if ctx.invoked_subcommand is None:
        _run_interactive()


@app.command("interactive")
def interactive_command() -> None:
    _run_interactive()


@app.command("plugins")
def plugins_command() -> None:
    registry, report = build_registry()
    if report.errors:
        lines = "\n".join(f"{name}: {error}" for name, error in report.errors.items())
        console.print(warning_panel(lines, title="Plugins non chargés"))
    console.print(plugins_table(registry.all()))


@app.command("scan")
def scan_command(
    target: str = typer.Argument(..., help="URL ou domaine de la cible."),
    mode: str = typer.Option("full", "--mode", "-m", help="full, passive, config-only, custom."),
    scope: Optional[Path] = typer.Option(None, "--scope", help="Fichier de périmètre."),
    plugins: Optional[str] = typer.Option(None, "--plugins", "-p", help="Plugins séparés par des virgules."),
    intrusive: bool = typer.Option(False, "--intrusive/--no-intrusive", help="Active les plugins intrusifs."),
    rate: float = typer.Option(10.0, "--rate", help="Requêtes par seconde."),
    timeout: float = typer.Option(10.0, "--timeout", help="Timeout par requête (s)."),
    concurrency: int = typer.Option(10, "--concurrency", help="Requêtes simultanées."),
    proxy: Optional[str] = typer.Option(None, "--proxy", help="Proxy HTTP."),
    formats: str = typer.Option("html,json", "--format", "-f", help="html,md,json,sarif."),
    output: Path = typer.Option(Path("output"), "--output", "-o", help="Dossier de sortie."),
    insecure: bool = typer.Option(False, "--insecure", help="Ne vérifie pas le certificat TLS."),
    include_subdomains: bool = typer.Option(False, "--include-subdomains", help="Inclut les sous-domaines."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Confirme disposer de l'autorisation."),
) -> None:
    try:
        normalized = parse_target(target).geturl()
        registry, _ = build_registry()
        if plugins:
            names = [name.strip() for name in plugins.split(",") if name.strip()]
        else:
            names = [p.name for p in plugins_for_mode(registry, mode, allow_intrusive=intrusive)]
        selected = registry.select(names=names)
        config = ScanConfig(
            target=normalized,
            mode=mode,
            plugins=[plugin_cls.name for plugin_cls in selected],
            scope_file=scope,
            include_subdomains=include_subdomains,
            allow_intrusive=intrusive or any(plugin_cls.intrusive for plugin_cls in selected),
            rate=rate,
            timeout=timeout,
            concurrency=concurrency,
            proxy=proxy,
            verify_tls=not insecure,
            formats=[fmt.strip() for fmt in formats.split(",") if fmt.strip()],
            output_dir=output,
        )
        config.validate()
        if not config.build_scope().is_allowed(config.target):
            raise ScopeViolationError(config.target)
    except WardenError as exc:
        console.print(error_panel(str(exc)))
        raise typer.Exit(2)

    if not yes and not typer.confirm(
        "Confirmes-tu avoir l'autorisation de tester cette cible ?", default=False
    ):
        raise typer.Exit(1)

    _launch(config)


@app.command("report")
def report_command(
    source: Path = typer.Argument(..., help="Rapport JSON généré par WARDEN."),
    formats: str = typer.Option("html,md", "--format", "-f", help="html,md,json,sarif."),
    output: Path = typer.Option(Path("output"), "--output", "-o", help="Dossier de sortie."),
) -> None:
    try:
        report = load_report(source)
        selected = [fmt.strip() for fmt in formats.split(",") if fmt.strip()]
        paths = write_report_dict(report, selected, output, protect=source)
    except (WardenError, OSError) as exc:
        console.print(error_panel(str(exc)))
        raise typer.Exit(2)
    for generated in paths:
        console.print(f"[success]✔[/success] {generated}")
