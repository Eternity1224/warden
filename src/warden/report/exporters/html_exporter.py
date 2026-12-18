from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from warden.report.builder import CONFIDENCE_LABELS, SEVERITY_LABELS, SEVERITY_ORDER

TEMPLATE_DIR = Path(__file__).resolve().parents[1] / "templates"
ASSETS_DIR = TEMPLATE_DIR / "assets"


def _environment() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )


def render_html(report: dict) -> str:
    template = _environment().get_template("report.html.j2")
    return template.render(
        report=report,
        css=(ASSETS_DIR / "style.css").read_text(encoding="utf-8"),
        js=(ASSETS_DIR / "script.js").read_text(encoding="utf-8"),
        severities=SEVERITY_ORDER,
        labels=SEVERITY_LABELS,
        conf_labels=CONFIDENCE_LABELS,
    )
