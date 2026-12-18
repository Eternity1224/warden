from questionary import Style
from rich.console import Console
from rich.theme import Theme

ACCENT = "#00d7ff"

console = Console(
    theme=Theme(
        {
            "accent": f"bold {ACCENT}",
            "info": "cyan",
            "success": "bold green",
            "warning": "bold yellow",
            "error": "bold red",
            "muted": "dim",
        }
    )
)

SEVERITY_STYLES = {
    "info": "cyan",
    "low": "green",
    "medium": "yellow",
    "high": "red",
    "critical": "bold white on red",
}

QUESTION_STYLE = Style(
    [
        ("qmark", f"fg:{ACCENT} bold"),
        ("question", "bold"),
        ("answer", f"fg:{ACCENT} bold"),
        ("pointer", f"fg:{ACCENT} bold"),
        ("highlighted", f"fg:{ACCENT} bold"),
        ("selected", "fg:#5fd75f"),
        ("separator", "fg:#6c6c6c"),
        ("instruction", "fg:#808080"),
        ("text", ""),
    ]
)
