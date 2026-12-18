import asyncio
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from typer.testing import CliRunner

from warden.cli import app
from warden.core.engine import run_scan_async
from warden.core.exceptions import ReportError
from warden.core.models import Confidence, Endpoint, Finding, Param, Severity
from warden.core.plugins.loader import build_registry
from warden.core.result import ScanResult
from warden.core.scheduler import STATUS_FAILED, STATUS_OK, STATUS_SKIPPED, STATUS_TIMEOUT, PluginOutcome
from warden.core.settings import ScanConfig, plugins_for_mode
from warden.report.builder import SCHEMA_VERSION, SEVERITY_ORDER, build_report
from warden.report.exporters.html_exporter import render_html
from warden.report.exporters.json_exporter import render_json
from warden.report.exporters.markdown_exporter import render_markdown
from warden.report.exporters.sarif_exporter import render_sarif
from warden.report.writer import load_report, write_report_dict, write_reports

out = Console()
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "vulnerable_server.py"
STATE: dict = {}
VOID_TAGS = {"meta", "br", "hr", "input", "img", "link", "area", "base", "col", "embed", "source", "track", "wbr"}
SECRETS = ("supersecret", "abc123")


def expect(condition, message="assertion échouée"):
    if not condition:
        raise AssertionError(message)


class Probe(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []
        self.errors = []
        self.tags = Counter()
        self.attrs = set()
        self.links = []

    def handle_starttag(self, tag, attrs):
        self.tags[tag] += 1
        for name, value in attrs:
            self.attrs.add(name)
            if name in ("src", "href"):
                self.links.append((tag, value or ""))
        if tag not in VOID_TAGS:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.tags[tag] += 1
        for name, _ in attrs:
            self.attrs.add(name)

    def handle_endtag(self, tag):
        if self.stack and self.stack[-1] == tag:
            self.stack.pop()
            return
        self.errors.append(f"</{tag}> inattendu (pile : {self.stack[-3:]})")
        if tag in self.stack:
            while self.stack and self.stack.pop() != tag:
                pass


def probe(html):
    parser = Probe()
    parser.feed(html)
    parser.close()
    return parser


def fences_balanced(markdown):
    opened = None
    for line in markdown.splitlines():
        match = re.match(r"^(`{3,})", line)
        if not match:
            continue
        ticks = match.group(1)
        if opened is None:
            opened = len(ticks)
        elif len(ticks) >= opened and line.strip() == ticks:
            opened = None
    return opened is None


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def start_server():
    port = free_port()
    process = subprocess.Popen(
        [sys.executable, str(FIXTURE), str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return process, port
        except OSError:
            time.sleep(0.1)
    process.kill()
    raise RuntimeError("le serveur de test ne démarre pas")


async def scan_lab(port):
    registry, _ = build_registry()
    names = [plugin_cls.name for plugin_cls in plugins_for_mode(registry, "config-only")]
    config = ScanConfig(
        target=f"http://127.0.0.1:{port}",
        mode="config-only",
        plugins=names,
        rate=100,
        timeout=5,
        concurrency=5,
    )
    return await run_scan_async(config, registry=registry)


def synthetic(findings, outcomes=None, config=None, endpoints=None):
    started = datetime(2026, 12, 13, 10, 0, 0, tzinfo=timezone.utc)
    default_endpoints = [
        Endpoint(
            url="https://ouritek.com/a|b?q=1",
            params=[Param(name="q", sample_value="1")],
            status_code=200,
        )
    ]
    return ScanResult(
        target="https://ouritek.com/",
        config=config or {"mode": "full", "proxy": None},
        started_at=started,
        finished_at=started + timedelta(seconds=12),
        endpoints=endpoints if endpoints is not None else default_endpoints,
        technologies={"nginx": "1.25"},
        subdomains=["api.ouritek.com"],
        findings=findings,
        outcomes=outcomes or [],
        request_count=42,
        blocked_count=1,
    )


def make_finding(**overrides):
    values = dict(
        plugin="demo",
        title="Titre",
        severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED,
        endpoint=Endpoint(url="https://ouritek.com/a|b?q=1"),
        parameter="q",
        description="desc",
        evidence="preuve",
        request="GET /",
        remediation="corriger",
        references=["https://example.com/doc"],
        cwe="CWE-79",
        owasp="A03:2021",
    )
    values.update(overrides)
    return Finding(**values)


def t_builder_structure():
    report = STATE["report"]
    expect(report["schema_version"] == SCHEMA_VERSION, report["schema_version"])
    expect(report["tool"]["name"] == "WARDEN", report["tool"])
    findings = report["findings"]
    expect(len(findings) > 5, f"{len(findings)} findings seulement")
    required = {
        "id", "plugin", "title", "severity", "confidence", "url", "method", "parameter",
        "description", "evidence", "request", "response", "remediation", "references",
        "cwe", "owasp", "found_at",
    }
    for finding in findings:
        expect(required <= set(finding), f"clés manquantes : {required - set(finding)}")
        expect(finding["evidence"] and finding["request"], f"preuve vide : {finding['title']}")
    ranks = [SEVERITY_ORDER.index(item["severity"]) for item in findings]
    expect(ranks == sorted(ranks), "findings non triés par sévérité")
    summary = report["summary"]
    expect(summary["total_findings"] == len(findings), "total incohérent")
    expect(sum(summary["by_severity"].values()) == len(findings), "compteurs de sévérité")
    expect(sum(summary["by_confidence"].values()) == len(findings), "compteurs de confiance")
    expect(len({item["id"] for item in findings}) == len(findings), "doublons")
    expect(summary["coverage_complete"] is True and report["coverage"]["issues"] == [], "couverture")
    expect(len(report["coverage"]["executed"]) == 5, report["coverage"]["executed"])
    expect(report["attack_surface"]["endpoints"], "aucun endpoint")
    return f"{len(findings)} findings, {summary['endpoints']} endpoints, couverture complète"


def t_redaction_and_clip():
    finding = make_finding(
        request="GET /\nAuthorization: Bearer topsecret\nCookie: a=1; b=2",
        response="HTTP 200\nSet-Cookie: sid=SECRETVAL; HttpOnly; Path=/\nX-Other: ok",
        evidence="x" * 10000,
    )
    result = synthetic([finding], config={"mode": "full", "proxy": "http://user:pw@127.0.0.1:8080"})
    report = build_report(result)
    dump = json.dumps(report)
    for secret in ("topsecret", "SECRETVAL", "a=1"):
        expect(secret not in dump, f"secret conservé : {secret}")
    item = report["findings"][0]
    expect("HttpOnly" in item["response"] and "sid=****" in item["response"], item["response"])
    expect("X-Other: ok" in item["response"], "en-tête anodin altéré")
    expect("tronqué" in item["evidence"] and len(item["evidence"]) < 4100, len(item["evidence"]))
    expect(report["scan"]["config"]["proxy"] == "http://127.0.0.1:8080", report["scan"]["config"])
    return "Authorization, Cookie, Set-Cookie, proxy masqués ; texte tronqué"


def t_json():
    report = STATE["report"]
    text = render_json(report)
    expect(json.loads(text) == report, "aller-retour JSON différent")
    expect("é" in text and "\\u00e9" not in text, "accents échappés")
    expect(text.endswith("\n"), "pas de saut de ligne final")
    for secret in SECRETS:
        expect(secret not in text, f"secret du laboratoire dans le JSON : {secret}")
    return f"{len(text)} caractères, aller-retour identique, aucun secret"


def t_markdown():
    text = render_markdown(STATE["report"])
    for needle in ("# Rapport WARDEN", "## Résumé", "## Surface d'attaque", "## Findings", "## Couverture", "## Limites"):
        expect(needle in text, f"section absente : {needle}")
    expect(".env" in text, "finding .env absent")
    expect(fences_balanced(text), "blocs de code non fermés")
    for secret in SECRETS:
        expect(secret not in text, f"secret dans le Markdown : {secret}")
    expect("Couverture incomplète" not in text, "bannière affichée à tort")
    return f"{len(text.splitlines())} lignes, sections et blocs de code valides"


def t_markdown_escaping():
    finding = make_finding(title="A | B", evidence="ligne\n```\ninterne\n```\nfin")
    text = render_markdown(build_report(synthetic([finding])))
    expect("a\\|b" in text, "pipe non échappé dans le tableau des endpoints")
    expect(fences_balanced(text), "blocs de code cassés par des ``` dans la preuve")
    expect("````" in text, "fence plus longue non utilisée")
    expect("interne" in text, "contenu de la preuve perdu")
    return "pipes échappés, fences adaptées au contenu"


def t_html_structure():
    html = render_html(STATE["report"])
    parser = probe(html)
    expect(not parser.errors, parser.errors[:3])
    expect(not parser.stack, f"balises non fermées : {parser.stack}")
    expect(parser.tags["script"] == 1 and parser.tags["style"] == 1, parser.tags)
    for tag in ("link", "img", "iframe", "object", "embed"):
        expect(parser.tags[tag] == 0, f"balise <{tag}> présente")
    for tag, value in parser.links:
        expect(tag == "a" and value.startswith(("http://", "https://")), f"ressource inattendue : {tag} {value}")
    expect(parser.tags["details"] >= len(STATE["report"]["findings"]), "findings non rendus")
    expect('id="search"' in html and "data-filter" in html, "barre de filtres absente")
    expect("Couverture incomplète" not in html, "bannière affichée à tort")
    for secret in SECRETS:
        expect(secret not in html, f"secret dans le HTML : {secret}")
    return f"{len(html) // 1024} Ko, HTML cohérent, aucune ressource externe"


def t_html_escaping():
    finding = make_finding(
        title="<img src=x onerror=alert(1)>",
        evidence="</pre><script>alert(2)</script>",
        references=["javascript:alert(3)", "https://example.com/x"],
        endpoint=Endpoint(url='https://ouritek.com/?a="><b>x'),
    )
    html = render_html(build_report(synthetic([finding])))
    parser = probe(html)
    expect(parser.tags["img"] == 0, "balise <img> injectée")
    expect(parser.tags["script"] == 1, f"{parser.tags['script']} balises <script>")
    expect("onerror" not in parser.attrs, "attribut onerror injecté")
    expect("&lt;img" in html and "&lt;script&gt;alert(2)" in html, "texte non échappé")
    hrefs = [value for tag, value in parser.links if tag == "a"]
    expect(hrefs == ["https://example.com/x"], f"liens : {hrefs}")
    return "balises, attributs et liens javascript: neutralisés"


def t_sarif():
    text = render_sarif(STATE["report"])
    document = json.loads(text)
    expect(document["version"] == "2.1.0" and "$schema" in document, "en-tête SARIF")
    run = document["runs"][0]
    expect(run["tool"]["driver"]["name"] == "WARDEN", run["tool"])
    rules = run["tool"]["driver"]["rules"]
    results = run["results"]
    expect(len(results) == len(STATE["report"]["findings"]), "nombre de résultats")
    ids = [rule["id"] for rule in rules]
    expect(len(ids) == len(set(ids)), "règles en double")
    for result in results:
        expect(rules[result["ruleIndex"]]["id"] == result["ruleId"], "ruleIndex incohérent")
        expect(result["level"] in ("error", "warning", "note"), result["level"])
        expect(result["partialFingerprints"]["wardenFingerprint/v1"], "empreinte absente")
    expect(run["invocations"][0]["executionSuccessful"] is True, run["invocations"])
    return f"{len(rules)} règles, {len(results)} résultats"


def t_sarif_rule_merge():
    high = make_finding(severity=Severity.HIGH, confidence=Confidence.CONFIRMED, endpoint=Endpoint(url="https://ouritek.com/a"))
    medium = make_finding(severity=Severity.MEDIUM, confidence=Confidence.TENTATIVE, endpoint=Endpoint(url="https://ouritek.com/b"))
    document = json.loads(render_sarif(build_report(synthetic([medium, high]))))
    run = document["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    expect(len(rules) == 1 and len(run["results"]) == 2, f"{len(rules)} règle(s)")
    expect(rules[0]["properties"]["security-severity"] == "8.0", rules[0]["properties"])
    expect(rules[0]["defaultConfiguration"]["level"] == "error", rules[0])
    expect(rules[0]["properties"]["precision"] == "high", rules[0]["properties"])
    return "règle commune fusionnée sur la sévérité la plus haute"


def failing_outcomes():
    return [
        PluginOutcome("ok_plugin", "config", STATUS_OK, duration=0.4),
        PluginOutcome("boom_plugin", "config", STATUS_FAILED, detail="RuntimeError: boom"),
        PluginOutcome("slow_plugin", "recon", STATUS_TIMEOUT, detail="timeout après 5 s"),
        PluginOutcome("skip_plugin", "vuln", STATUS_SKIPPED, detail="aucun paramètre découvert"),
    ]


def t_incomplete_coverage():
    report = build_report(synthetic([], outcomes=failing_outcomes()))
    expect(report["summary"]["coverage_complete"] is False, "couverture déclarée complète")
    expect(len(report["coverage"]["issues"]) == 2, report["coverage"]["issues"])
    expect(len(report["coverage"]["skipped"]) == 1, "plugin ignoré non listé")
    expect("Couverture incomplète" in render_markdown(report), "bannière Markdown")
    html = render_html(report)
    expect("Couverture incomplète" in html and "RuntimeError: boom" in html, "bannière HTML")
    sarif = json.loads(render_sarif(report))["runs"][0]["invocations"][0]
    expect(sarif["executionSuccessful"] is False, sarif)
    expect(len(sarif["toolExecutionNotifications"]) == 2, sarif)
    return "plugins en erreur signalés dans les 3 formats"


def t_empty_report():
    report = build_report(synthetic([], endpoints=[]))
    expect(report["summary"]["total_findings"] == 0, "total")
    expect(json.loads(render_json(report))["findings"] == [], "JSON")
    expect("Aucun finding" in render_markdown(report), "Markdown")
    html = render_html(report)
    expect("Aucun finding" in html and not probe(html).errors, "HTML")
    expect(json.loads(render_sarif(report))["runs"][0]["results"] == [], "SARIF")
    return "rapport sans finding rendu dans les 4 formats"


def t_writer_files():
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "sub" / "deep"
        paths = write_reports(STATE["result"], ["html", "md", "json", "sarif"], target)
        expect(len(paths) == 4 and all(path.is_file() for path in paths), paths)
        pattern = re.compile(r"^warden_127\.0\.0\.1_\d+_\d{8}_\d{6}\.(html|md|json|sarif)$")
        for path in paths:
            expect(pattern.match(path.name), f"nom inattendu : {path.name}")
            expect(path.stat().st_size > 100, f"fichier vide : {path.name}")
            if os.name == "posix":
                expect(path.stat().st_mode & 0o077 == 0, f"droits trop larges : {path.name}")
        expect(not list(target.glob("*.tmp")) and not list(target.glob(".*.tmp")), "fichier temporaire restant")
        again = write_reports(STATE["result"], ["json"], target)
        expect(again[0] == next(p for p in paths if p.suffix == ".json"), "nom non stable")
        deduped = write_reports(STATE["result"], ["json", "json"], target)
        expect(len(deduped) == 1, "format dupliqué")
    return "4 fichiers, noms stables, droits 600, aucun fichier temporaire"


def t_writer_errors():
    report = STATE["report"]
    with tempfile.TemporaryDirectory() as tmp:
        never = Path(tmp) / "never"
        for formats in (["json", "bogus"], []):
            try:
                write_report_dict(report, formats, never)
            except ReportError:
                continue
            raise AssertionError(f"formats acceptés : {formats}")
        expect(not never.exists(), "dossier créé malgré l'erreur")
        written = write_report_dict(report, ["json"], tmp)[0]
        try:
            write_report_dict(report, ["json"], tmp, protect=written)
        except ReportError as exc:
            expect("overwrite" in str(exc), str(exc))
        else:
            raise AssertionError("écrasement du rapport source autorisé")
        broken = dict(report)
        broken["findings"] = [{"title": "incomplet"}]
        try:
            write_report_dict(broken, ["html"], Path(tmp) / "broken")
        except ReportError:
            pass
        else:
            raise AssertionError("données invalides acceptées")
    return "formats invalides, écrasement et données corrompues refusés proprement"


def t_load_report():
    report = STATE["report"]
    with tempfile.TemporaryDirectory() as tmp:
        good = Path(tmp) / "good.json"
        good.write_text(render_json(report), encoding="utf-8")
        expect(load_report(good) == report, "aller-retour fichier")
        bad_cases = {
            "absent.json": None,
            "invalid.json": "{pas du json",
            "list.json": "[]",
            "foreign.json": '{"hello": 1}',
            "future.json": json.dumps({**report, "schema_version": "9.0"}),
        }
        for name, content in bad_cases.items():
            path = Path(tmp) / name
            if content is not None:
                path.write_text(content, encoding="utf-8")
            try:
                load_report(path)
            except ReportError:
                continue
            raise AssertionError(f"fichier accepté : {name}")
    return "rapport valide relu, 5 fichiers invalides refusés"


def t_cli_report():
    runner = CliRunner()
    with tempfile.TemporaryDirectory() as tmp:
        source = write_reports(STATE["result"], ["json"], Path(tmp) / "src")[0]
        output = Path(tmp) / "converted"
        result = runner.invoke(app, ["report", str(source), "-f", "md,html,sarif", "-o", str(output)])
        expect(result.exit_code == 0, result.output)
        names = sorted(path.suffix for path in output.iterdir())
        expect(names == [".html", ".md", ".sarif"], names)
        result = runner.invoke(app, ["report", str(source), "-f", "json", "-o", str(source.parent)])
        expect(result.exit_code == 2, f"écrasement non refusé : {result.output}")
        result = runner.invoke(app, ["report", str(Path(tmp) / "absent.json")])
        expect(result.exit_code == 2, "fichier absent accepté")
        result = runner.invoke(app, ["report", str(source), "-f", "pdf", "-o", str(output)])
        expect(result.exit_code == 2, "format invalide accepté")
    return "conversion JSON vers md/html/sarif, erreurs avec code 2"


TESTS = [
    ("rapport : structure et cohérence", t_builder_structure),
    ("rapport : secrets masqués et textes tronqués", t_redaction_and_clip),
    ("JSON : aller-retour sans fuite", t_json),
    ("Markdown : sections et blocs de code", t_markdown),
    ("Markdown : échappement", t_markdown_escaping),
    ("HTML : structure autonome", t_html_structure),
    ("HTML : injection neutralisée", t_html_escaping),
    ("SARIF : document valide", t_sarif),
    ("SARIF : fusion des règles", t_sarif_rule_merge),
    ("couverture incomplète signalée", t_incomplete_coverage),
    ("rapport vide", t_empty_report),
    ("écriture des fichiers", t_writer_files),
    ("erreurs d'écriture", t_writer_errors),
    ("relecture d'un rapport JSON", t_load_report),
    ("commande warden report", t_cli_report),
]


def main():
    process, port = start_server()
    failures = 0
    try:
        out.print(f"[bold]WARDEN[/] tests de l'étape 7  |  labo local : http://127.0.0.1:{port}\n")
        try:
            STATE["result"] = asyncio.run(scan_lab(port))
            STATE["report"] = build_report(STATE["result"])
            out.print(
                f"  scan du labo : {len(STATE['result'].findings)} findings, "
                f"{STATE['result'].request_count} requêtes\n"
            )
        except Exception as exc:
            out.print(f"[bold red]Impossible de scanner le labo :[/] {escape(type(exc).__name__)}: {escape(str(exc))}")
            return 1
        for name, func in TESTS:
            started = time.monotonic()
            try:
                detail = func() or ""
                status, style = "PASS", "green"
            except AssertionError as exc:
                detail, status, style = str(exc) or "assertion échouée", "FAIL", "bold red"
            except Exception as exc:
                detail, status, style = f"{type(exc).__name__}: {exc}", "ERROR", "bold red"
            if status != "PASS":
                failures += 1
            elapsed = time.monotonic() - started
            out.print(f"  [{style}]{status:<5}[/] {escape(name)}  [dim]{escape(str(detail)[:200])} ({elapsed:.2f}s)[/]")
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
    out.print()
    if failures:
        out.print(f"[bold red]{failures} test(s) en échec.[/]")
        return 1
    out.print(f"[bold green]Les {len(TESTS)} tests ont réussi.[/]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
