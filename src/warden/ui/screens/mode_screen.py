from warden.ui.prompts import Choice, ask_select

MODE_LABELS = {
    "full": "Full recon      toutes les phases : recon, crawl, config, vuln",
    "passive": "Passif          reconnaissance seulement, pas de charges de test",
    "config-only": "Config seule     CORS, en-têtes, cookies, TLS, fichiers exposés",
    "custom": "Personnalisé     tu choisis les plugins un par un",
}


def ask_mode() -> str:
    choices = [Choice(title=label, value=mode) for mode, label in MODE_LABELS.items()]
    return ask_select("Mode de scan", choices)
