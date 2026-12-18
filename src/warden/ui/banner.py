from rich import box
from rich.align import Align
from rich.console import Group
from rich.panel import Panel
from rich.text import Text

from warden import __version__
from warden.ui.theme import console

LOGO_LINES = (
    "██╗    ██╗ █████╗ ██████╗ ██████╗ ███████╗███╗   ██╗",
    "██║    ██║██╔══██╗██╔══██╗██╔══██╗██╔════╝████╗  ██║",
    "██║ █╗ ██║███████║██████╔╝██║  ██║█████╗  ██╔██╗ ██║",
    "██║███╗██║██╔══██║██╔══██╗██║  ██║██╔══╝  ██║╚██╗██║",
    "╚███╔███╔╝██║  ██║██║  ██║██████╔╝███████╗██║ ╚████║",
    " ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ ╚══════╝╚═╝  ╚═══╝",
)
GRADIENT = ("#00e5ff", "#00ccff", "#00b2ff", "#0099ff", "#0080ff", "#0066ff")
TAGLINE = "Web Application Recon & Detection Engine"


def _logo() -> Text:
    logo = Text(justify="center")
    last = len(LOGO_LINES) - 1
    for index, line in enumerate(LOGO_LINES):
        logo.append(line + ("\n" if index < last else ""), style=GRADIENT[index])
    return logo


def print_banner() -> None:
    if console.width < 64:
        console.print(Text("WARDEN", style="accent"))
        console.print(Text(TAGLINE, style="muted"))
    else:
        body = Group(
            Align.center(_logo()),
            Text(""),
            Align.center(Text(TAGLINE, style="info")),
            Align.center(Text(f"v{__version__}  ·  usage autorisé uniquement", style="muted")),
        )
        console.print(
            Align.center(
                Panel(body, box=box.DOUBLE, border_style="accent", padding=(1, 4), expand=False)
            )
        )
    console.print()
