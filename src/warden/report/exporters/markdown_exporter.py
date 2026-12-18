import re

from warden.report.builder import CONFIDENCE_LABELS, SEVERITY_LABELS, SEVERITY_ORDER

MAX_ENDPOINT_ROWS = 200


def _line(value) -> str:
    return re.sub(r"\s+", " ", "" if value is None else str(value)).strip()


def _cell(value) -> str:
    return _line(value).replace("\\", "\\\\").replace("|", "\\|")


def _code(value) -> str:
    return "`" + _line(value).replace("`", "'") + "`"


def _fence(text: str) -> str:
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}\n{text}\n{ticks}"


def _table(headers: list[str], rows: list[list]) -> list[str]:
    lines = [
        "| " + " | ".join(headers) + " |",
        "|" + "|".join(" --- " for _ in headers) + "|",
    ]
    for row in rows:
        lines.append("| " + " | ".join(_cell(value) for value in row) + " |")
    return lines


def _finding_lines(finding: dict) -> list[str]:
    severity = SEVERITY_LABELS.get(finding["severity"], finding["severity"])
    confidence = CONFIDENCE_LABELS.get(finding["confidence"], finding["confidence"])
    facts = [("Sévérité", _line(severity)), ("Confiance", _line(confidence))]
    if finding["url"]:
        facts.append(("Où", _code(f"{finding['method'] or 'GET'} {finding['url']}")))
    if finding["parameter"]:
        facts.append(("Paramètre", _code(finding["parameter"])))
    facts.append(("Plugin", _code(finding["plugin"])))
    if finding["cwe"]:
        facts.append(("CWE", _line(finding["cwe"])))
    if finding["owasp"]:
        facts.append(("OWASP", _line(finding["owasp"])))

    lines = [f"#### {_line(finding['title'])}", ""]
    lines += [f"- **{label}** : {value}" for label, value in facts]
    lines.append("")
    if finding["description"]:
        lines += [finding["description"].strip(), ""]
    for label, key in (("Preuve", "evidence"), ("Requête", "request"), ("Réponse", "response")):
        if finding[key]:
            lines += [f"**{label}**", "", _fence(finding[key]), ""]
    if finding["remediation"]:
        lines += ["**Recommandation**", "", finding["remediation"].strip(), ""]
    if finding["references"]:
        lines += ["**Références**", ""]
        lines += [f"- {_line(reference)}" for reference in finding["references"]]
        lines.append("")
    return lines


def render_markdown(report: dict) -> str:
    scan = report["scan"]
    summary = report["summary"]
    surface = report["attack_surface"]
    coverage = report["coverage"]

    lines = [f"# Rapport WARDEN : {_line(scan['target'])}", ""]
    lines += [
        f"- **Mode** : {_line(scan['mode'])}",
        f"- **Début** : {_line(scan['started_at'])}",
        f"- **Durée** : {scan['duration_seconds']} s",
        f"- **Requêtes** : {scan['requests']} envoyées, {scan['blocked_requests']} bloquées (hors périmètre)",
        f"- **Généré le** : {_line(report['generated_at'])} par WARDEN {_line(report['tool']['version'])}",
        "",
    ]

    if not summary["coverage_complete"]:
        lines += [
            "> **Couverture incomplète** : certains plugins n'ont pas pu s'exécuter. "
            "L'absence de finding ne prouve pas l'absence de faille.",
            ">",
        ]
        lines += [f"> - {_line(issue)}" for issue in coverage["issues"]]
        lines.append("")

    lines += ["## Résumé", ""]
    rows = [[SEVERITY_LABELS[name], summary["by_severity"][name]] for name in SEVERITY_ORDER]
    lines += _table(["Sévérité", "Nombre"], rows)
    plugins = summary["plugins"]
    lines += [
        "",
        f"**{summary['total_findings']}** finding(s). Plugins : {plugins['executed']} exécuté(s), "
        f"{plugins['skipped']} ignoré(s), {plugins['failed']} en erreur.",
        "",
        "## Surface d'attaque",
        "",
        "### Technologies",
        "",
    ]
    if surface["technologies"]:
        for tech in surface["technologies"]:
            version = f" {tech['version']}" if tech["version"] else ""
            lines.append(f"- {_line(tech['name'])}{_line(version) and ' ' + _line(version)}")
    else:
        lines.append("Aucune technologie détectée.")
    lines += ["", "### Sous-domaines", ""]
    if surface["subdomains"]:
        lines += [f"- {_line(host)}" for host in surface["subdomains"]]
    else:
        lines.append("Aucun sous-domaine découvert.")

    endpoints = surface["endpoints"]
    lines += ["", f"### Endpoints ({len(endpoints)})", ""]
    if endpoints:
        rows = [
            [
                endpoint["method"],
                endpoint["url"],
                endpoint["status_code"] if endpoint["status_code"] is not None else "-",
                ", ".join(f"{p['name']} ({p['location']})" for p in endpoint["params"]) or "-",
            ]
            for endpoint in endpoints[:MAX_ENDPOINT_ROWS]
        ]
        lines += _table(["Méthode", "URL", "Statut", "Paramètres"], rows)
        if len(endpoints) > MAX_ENDPOINT_ROWS:
            lines += ["", f"... et {len(endpoints) - MAX_ENDPOINT_ROWS} autre(s) dans le rapport JSON."]
    else:
        lines.append("Aucun endpoint.")

    lines += ["", "## Findings", ""]
    if not report["findings"]:
        lines += ["Aucun finding.", ""]
    for severity in SEVERITY_ORDER:
        group = [item for item in report["findings"] if item["severity"] == severity]
        if not group:
            continue
        lines += [f"### {SEVERITY_LABELS[severity]} ({len(group)})", ""]
        for finding in group:
            lines += _finding_lines(finding)

    lines += ["## Couverture", "", "### Plugins exécutés", ""]
    if coverage["executed"]:
        rows = [
            [item["name"], item["phase"], f"{item['duration_seconds']} s", item["findings"]]
            for item in coverage["executed"]
        ]
        lines += _table(["Plugin", "Phase", "Durée", "Findings"], rows)
    else:
        lines.append("Aucun plugin exécuté.")
    if coverage["skipped"]:
        lines += ["", "### Plugins ignorés", ""]
        lines += _table(
            ["Plugin", "Phase", "Raison"],
            [[item["name"], item["phase"], item["reason"]] for item in coverage["skipped"]],
        )
    if coverage["failed"]:
        lines += ["", "### Plugins en erreur", ""]
        lines += _table(
            ["Plugin", "Phase", "Statut", "Erreur"],
            [[i["name"], i["phase"], i["status"], i["error"]] for i in coverage["failed"]],
        )

    lines += ["", "## Limites", ""]
    lines += [f"- {_line(item)}" for item in report["limitations"]]
    return "\n".join(lines).rstrip() + "\n"
