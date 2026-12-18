from pathlib import Path

from warden.core.settings import ScanConfig
from warden.ui.prompts import Choice, ask_checkbox, ask_confirm, ask_text
from warden.ui.validators import non_empty_validator, number_validator, proxy_validator


def ask_formats() -> list[str]:
    choices = [
        Choice("HTML       rapport visuel complet", value="html", checked=True),
        Choice("Markdown   pour GitHub, wiki, bug bounty", value="md"),
        Choice("JSON       pour brancher d'autres outils", value="json", checked=True),
        Choice("SARIF      pour les outils d'analyse de sécurité", value="sarif"),
    ]
    return ask_checkbox(
        "Formats du rapport",
        choices,
        validate=lambda selected: True if selected else "Choisis au moins un format",
    )


def _number(message: str, default: float, minimum: float, maximum: float) -> float:
    answer = ask_text(
        message, default=f"{default:g}", validate=number_validator(minimum, maximum)
    )
    return float(answer.strip().replace(",", "."))


def ask_advanced(config: ScanConfig) -> ScanConfig:
    if not ask_confirm(
        "Modifier les options avancées (débit, timeout, proxy, sortie) ?", default=False
    ):
        return config
    config.rate = _number("Requêtes par seconde (max)", config.rate, 0.1, 200)
    config.timeout = _number("Timeout par requête (secondes)", config.timeout, 1, 120)
    config.concurrency = int(_number("Requêtes simultanées (max)", config.concurrency, 1, 100))
    proxy = ask_text("Proxy HTTP (vide = aucun)", validate=proxy_validator).strip()
    config.proxy = proxy or None
    config.output_dir = Path(
        ask_text(
            "Dossier de sortie", default=str(config.output_dir), validate=non_empty_validator
        ).strip()
    )
    return config
