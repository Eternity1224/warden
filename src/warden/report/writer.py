import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from jinja2 import TemplateError

from warden.core.exceptions import ReportError
from warden.core.result import ScanResult
from warden.report.builder import SCHEMA_VERSION, build_report
from warden.report.exporters.html_exporter import render_html
from warden.report.exporters.json_exporter import render_json
from warden.report.exporters.markdown_exporter import render_markdown
from warden.report.exporters.sarif_exporter import render_sarif
from warden.utils.fs import ensure_dir, safe_filename, write_text_atomic

RENDERERS = {
    "html": render_html,
    "md": render_markdown,
    "json": render_json,
    "sarif": render_sarif,
}
EXTENSIONS = {"html": "html", "md": "md", "json": "json", "sarif": "sarif"}
FORMATS = tuple(RENDERERS)


def render(report: dict, fmt: str) -> str:
    renderer = RENDERERS.get(fmt)
    if renderer is None:
        raise ReportError(f"unknown report format '{fmt}' (expected {', '.join(FORMATS)})")
    try:
        return renderer(report)
    except (TemplateError, KeyError, TypeError, AttributeError, IndexError) as exc:
        raise ReportError(
            f"cannot render {fmt} report: invalid report data ({type(exc).__name__}: {exc})"
        ) from exc


def default_basename(report: dict) -> str:
    scan = report["scan"]
    host = urlsplit(scan["target"]).netloc or scan["target"]
    stamp = re.sub(r"[^0-9T]", "", scan["started_at"][:19]).replace("T", "_")
    return f"warden_{safe_filename(host)}_{stamp}"


def write_report_dict(
    report: dict,
    formats: list[str],
    output_dir: str | Path,
    protect: str | Path | None = None,
) -> list[Path]:
    selected = list(dict.fromkeys(formats))
    if not selected:
        raise ReportError("no report format selected")
    unknown = [fmt for fmt in selected if fmt not in RENDERERS]
    if unknown:
        raise ReportError(
            f"unknown report format {', '.join(unknown)} (expected {', '.join(FORMATS)})"
        )

    directory = ensure_dir(output_dir)
    basename = default_basename(report)
    protected = Path(protect).resolve() if protect else None

    rendered: list[tuple[Path, str]] = []
    for fmt in selected:
        destination = directory / f"{basename}.{EXTENSIONS[fmt]}"
        if protected is not None and destination.resolve() == protected:
            raise ReportError(f"refusing to overwrite the source report: {destination}")
        rendered.append((destination, render(report, fmt)))
    return [write_text_atomic(destination, text) for destination, text in rendered]


def write_reports(
    result: ScanResult, formats: list[str], output_dir: str | Path
) -> list[Path]:
    return write_report_dict(build_report(result), formats, output_dir)


def load_report(path: str | Path) -> dict:
    source = Path(path)
    if not source.is_file():
        raise ReportError(f"report file not found: {source}")
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ReportError(f"cannot read report {source}: {exc}") from exc
    if not isinstance(data, dict) or "schema_version" not in data or "findings" not in data:
        raise ReportError(f"{source} is not a WARDEN JSON report")
    major = str(data["schema_version"]).split(".")[0]
    if major != SCHEMA_VERSION.split(".")[0]:
        raise ReportError(
            f"unsupported report schema {data['schema_version']} (supported: {SCHEMA_VERSION})"
        )
    return data
