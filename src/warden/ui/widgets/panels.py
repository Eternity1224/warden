from rich import box
from rich.console import RenderableType
from rich.panel import Panel
from rich.text import Text


def _panel(content: RenderableType, title: str, style: str) -> Panel:
    body = Text(content) if isinstance(content, str) else content
    return Panel(
        body,
        title=title,
        title_align="left",
        border_style=style,
        box=box.ROUNDED,
        padding=(0, 1),
    )


def info_panel(content: RenderableType, title: str = "Info") -> Panel:
    return _panel(content, title, "accent")


def success_panel(content: RenderableType, title: str = "OK") -> Panel:
    return _panel(content, title, "success")


def warning_panel(content: RenderableType, title: str = "Attention") -> Panel:
    return _panel(content, title, "warning")


def error_panel(content: RenderableType, title: str = "Erreur") -> Panel:
    return _panel(content, title, "error")
