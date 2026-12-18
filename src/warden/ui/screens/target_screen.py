import ipaddress
from dataclasses import dataclass

from warden.core.models import Target
from warden.ui.prompts import ask_confirm, ask_text
from warden.ui.theme import console
from warden.ui.validators import CheckResult, url_syntax_validator, validate_url
from warden.ui.widgets.panels import error_panel, success_panel, warning_panel
from warden.ui.widgets.tables import key_value_table
from warden.utils.url_tools import is_ip


@dataclass
class TargetChoice:
    target: Target
    verify_tls: bool
    include_subdomains: bool


def _is_private(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def _check(raw: str, verify_tls: bool) -> CheckResult:
    with console.status("Vérification de la cible...", spinner="dots"):
        return validate_url(raw, verify_tls=verify_tls)


def _show_result(result: CheckResult) -> None:
    rows: list[tuple[str, object]] = [
        ("URL", result.target.url),
        ("Adresses", ", ".join(result.addresses)),
        ("Statut HTTP", result.status_code),
        ("Serveur", result.server or "non communiqué"),
        ("Temps de réponse", f"{result.elapsed * 1000:.0f} ms"),
    ]
    if result.redirect:
        rows.append(("Redirection", result.redirect))
    console.print(success_panel(key_value_table(rows), title="Cible joignable"))
    if any(_is_private(address) for address in result.addresses):
        console.print(
            warning_panel("La cible résout vers une adresse privée ou locale.", title="Réseau")
        )


def ask_target() -> TargetChoice:
    while True:
        raw = ask_text("URL ou domaine de la cible", validate=url_syntax_validator).strip()
        verify_tls = True
        result = _check(raw, verify_tls)

        if not result.ok and result.tls_error:
            console.print(error_panel(result.message))
            if not ask_confirm("Continuer sans vérifier le certificat TLS ?", default=False):
                continue
            verify_tls = False
            result = _check(raw, verify_tls)

        if not result.ok:
            console.print(error_panel(result.message))
            continue

        _show_result(result)
        include_subdomains = False
        if not is_ip(result.target.host):
            include_subdomains = ask_confirm(
                f"Inclure les sous-domaines de {result.target.host} dans le périmètre ?",
                default=False,
            )
        return TargetChoice(result.target, verify_tls, include_subdomains)
