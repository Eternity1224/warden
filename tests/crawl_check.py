import asyncio
import json
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from rich.console import Console
from rich.markup import escape

from warden.core.context import Context
from warden.core.engine import run_scan_async
from warden.core.events import EventBus
from warden.core.http.client import HttpClient
from warden.core.models import Endpoint, Target
from warden.core.pipeline import Pipeline
from warden.core.plugins.loader import build_registry
from warden.core.plugins.resolver import resolve
from warden.core.scheduler import STATUS_FAILED, STATUS_OK, STATUS_SKIPPED
from warden.core.scope import Scope
from warden.core.settings import ScanConfig, plugins_for_mode
from warden.report.builder import build_report
from warden.report.exporters.html_exporter import render_html
from warden.report.exporters.json_exporter import render_json
from warden.report.exporters.markdown_exporter import render_markdown
from warden.report.exporters.sarif_exporter import render_sarif
from warden.utils.html_tools import parse_html

out = Console()
STATE: dict = {}
CRAWL_PLUGINS = ["crawler", "forms_params", "js_endpoints"]
FAKE_KEY = "AKIAIOSFODNN7EXAMPLE"
FAKE_TOKEN = "SECRETTOKEN123"

SEARCH_FORM = (
    '<form action="/search" method="get"><input name="q">'
    '<input type="submit" value="Go"></form>'
)
LOGIN_FORM = (
    '<form method="post" action="/login"><input name="user">'
    '<input type="password" name="pass"><input type="hidden" name="next" value="/home">'
    '<input type="submit"></form>'
)

JS_SOURCE = """const key = "%(key)s";
fetch("/api/users?id=1").then(r => r.json());
axios.post('/api/login', {u: 1});
var x = new XMLHttpRequest(); x.open("DELETE", "/api/items/5");
const route = "/internal/metrics";
const third = "https://cdn.example/other.js";
const own = "%(base)s/own-absolute";
//# sourceMappingURL=app.js.map
"""

SAMPLE_HTML = """<html><head><base href="/sub/"><meta http-equiv="refresh" content="5; url=/moved">
<script src="app.js"></script><script>var a = 1;</script></head><body>
<a href="page.html#frag">a</a><a href="/abs">b</a><a href="mailto:x@y.z">c</a>
<a href="javascript:void(0)">d</a><a href="#top">e</a><a href="//cdn.example.com/x">f</a>
<iframe src="frame.html"></iframe>
<form action="submit" method="POST" enctype="Multipart/Form-Data">
<input name="user" value="bob"><input type="checkbox" name="agree">
<input type="submit" name="go" value="Go">
<select name="color"><option value="red">R</option><option value="blue">B</option></select>
<textarea name="msg">hi</textarea><input type="password" name="pw"><input value="noname">
</form>
<form action="javascript:void(0)"><input name="ignored"></form>
<form><input name="empty_action"></form>
<form method="dialog" action="/d"><input name="dlg"></form>
<form action="/unclosed"><input name="last">
"""


def expect(condition, message="assertion échouée"):
    if not condition:
        raise AssertionError(message)


def html_page(body, head=""):
    return (
        "text/html; charset=utf-8",
        f"<html><head><title>Lab</title>{head}</head><body>{body}</body></html>",
    )


def build_pages(base):
    index_head = (
        '<script src="/static/app.js"></script>'
        '<script src="https://cdn.example/lib.js"></script>'
        "<script>fetch('/api/inline');</script>"
    )
    index_body = (
        '<a href="/about">About</a> <a href="/products?id=1">P1</a> '
        '<a href="/products?id=2">P2</a> <a href="/products?id=1&sort=asc">P3</a> '
        '<a href="/files/">Files</a> <a href="/logout">Logout</a> <a href="/admin/">Admin</a> '
        '<a href="/d1">Deep</a> <a href="https://external.example/x">Ext</a> '
        '<a href="mailto:a@b.c">m</a> <a href="javascript:void(0)">j</a> '
        '<a href="/img/logo.png">img</a> <a href="/login">login</a> <a href="/contact">c</a> '
        '<a href="/legacy-login">legacy</a> <a href="/sso">sso</a> <a href="/upload">up</a> '
        + SEARCH_FORM
    )
    about_body = (
        '<a href="/team">Team</a>'
        "<p>Warning: Undefined variable $x in /var/www/html/about.php on line 12</p>"
        + SEARCH_FORM
        + LOGIN_FORM
    )
    return {
        "/": html_page(index_body, index_head),
        "/about": html_page(about_body),
        "/team": html_page(SEARCH_FORM),
        "/products": html_page("<p>products</p>"),
        "/files/": (
            "text/html",
            "<html><head><title>Index of /files</title></head>"
            '<body><h1>Index of /files</h1><a href="a.txt">a.txt</a></body></html>',
        ),
        "/admin/": html_page("<p>admin</p>"),
        "/logout": html_page("<p>bye</p>"),
        "/d1": html_page('<a href="/d2">next</a>'),
        "/d2": html_page('<a href="/d3">next</a>'),
        "/d3": html_page('<a href="/d4">next</a>'),
        "/d4": html_page('<a href="/d5">next</a>'),
        "/d5": html_page("<p>end</p>"),
        "/secret-area/": html_page("<p>secret</p>"),
        "/from-sitemap": html_page("<p>sitemap</p>"),
        "/login": html_page(LOGIN_FORM),
        "/contact": html_page(
            '<form method="post" action="/contact">'
            f'<input type="hidden" name="csrf_token" value="{FAKE_TOKEN}">'
            '<input type="hidden" name="ref" value="42"><input name="email">'
            '<textarea name="msg"></textarea></form>'
        ),
        "/legacy-login": html_page(
            '<form action="/auth" method="get"><input name="u">'
            '<input type="password" name="p"></form>'
        ),
        "/sso": html_page(
            '<form method="post" action="http://localhost:9/auth"><input name="u">'
            '<input type="password" name="p"><input type="hidden" name="csrf" value="x"></form>'
        ),
        "/upload": html_page(
            '<form method="post" action="/upload" enctype="multipart/form-data">'
            '<input type="file" name="doc"><input type="hidden" name="csrf" value="y"></form>'
        ),
        "/many": html_page("".join(f'<a href="/p/{i}">p{i}</a>' for i in range(100))),
        "/robots.txt": (
            "text/plain",
            "User-agent: *\nDisallow: /secret-area/\nDisallow: /*.pdf$\n"
            f"Disallow: /private/delete-all/\nSitemap: {base}/sitemap.xml\n",
        ),
        "/sitemap.xml": (
            "application/xml",
            "<urlset>"
            f"<url><loc>{base}/from-sitemap</loc></url>"
            "<url><loc>https://other.example/x</loc></url></urlset>",
        ),
        "/static/app.js": (
            "application/javascript",
            JS_SOURCE % {"key": FAKE_KEY, "base": base},
        ),
        "/static/app.js.map": (
            "application/json",
            '{"version":3,"file":"app.js","sources":["src/a.ts"],"mappings":""}',
        ),
    }


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.hits.append(self.path)
        path = self.path.split("?")[0]
        entry = self.server.pages.get(path)
        if entry is None and path.startswith("/p/"):
            entry = html_page(f"<p>{path}</p>")
        if entry is None:
            self.respond(404, "text/plain", "not found")
        else:
            self.respond(200, entry[0], entry[1])

    def respond(self, status, content_type, body):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def start_server(builder):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base = f"http://127.0.0.1:{server.server_address[1]}"
    server.pages = builder(base)
    server.hits = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, base


def closed_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def run_plugins(base, names, target=None):
    registry, report = build_registry()
    expect(not report.errors, f"erreurs de chargement : {report.errors}")
    target_obj = Target.from_url(target or base)
    scope = Scope.from_targets([target_obj.host])
    async with HttpClient(scope, rate=0, timeout=5, retries=0) as http:
        ctx = Context(target=target_obj, scope=scope, http=http)
        ctx.add_endpoint(Endpoint(url=target_obj.url, source="seed"))
        outcomes = await Pipeline(ctx, registry.select(names=names), EventBus()).run()
    return ctx, {outcome.name: outcome for outcome in outcomes}


def key(path, method="GET"):
    return f"{method}|{STATE['base']}{path}"


def t_html_parser():
    parsed = parse_html(SAMPLE_HTML, "http://example.com/dir/index.html")
    expected_links = sorted(
        [
            "http://example.com/moved",
            "http://example.com/sub/page.html",
            "http://example.com/abs",
            "http://cdn.example.com/x",
            "http://example.com/sub/frame.html",
        ]
    )
    expect(sorted(parsed.links) == expected_links, f"liens : {sorted(parsed.links)}")
    expect(parsed.scripts == ["http://example.com/sub/app.js"], parsed.scripts)
    expect(parsed.inline_scripts == ["var a = 1;"], parsed.inline_scripts)
    expect(len(parsed.forms) == 4, f"{len(parsed.forms)} formulaires")
    first = parsed.forms[0]
    expect(first.action == "http://example.com/sub/submit" and first.method == "POST", first)
    expect(first.enctype == "multipart/form-data", first.enctype)
    names = [f.name for f in first.fields]
    expect(names == ["user", "agree", "color", "msg", "pw"], names)
    values = {f.name: f.value for f in first.fields}
    expect(values["user"] == "bob" and values["agree"] == "on" and values["color"] == "red", values)
    expect(parsed.forms[1].action == "http://example.com/dir/index.html", "action vide")
    expect(parsed.forms[2].method == "GET" and parsed.forms[2].action == "http://example.com/d", "dialog")
    expect(parsed.forms[3].action == "http://example.com/unclosed", "formulaire non fermé")
    parse_html("<a href='x'><<>>&&<form <script", "http://e.com/")
    return "liens, base, scripts, formulaires, cas tordus"


def t_registry():
    registry, report = build_registry()
    expect(not report.errors, report.errors)
    for name in CRAWL_PLUGINS:
        expect(name in registry and registry.get(name).phase == "crawl", f"{name} absent")
        expect(not registry.get(name).intrusive, f"{name} ne doit pas être intrusif")
    full = {p.name for p in plugins_for_mode(registry, "full")}
    expect(set(CRAWL_PLUGINS) <= full, "crawl absent du mode full")
    for mode in ("passive", "config-only"):
        expect(not set(CRAWL_PLUGINS) & {p.name for p in plugins_for_mode(registry, mode)}, mode)
    plan = [[p.name for p in batch] for batch in resolve(registry.select(names=CRAWL_PLUGINS))]
    expect(plan == [["crawler"], ["forms_params", "js_endpoints"]], plan)
    return f"{len(registry)} plugins, ordre {plan}"


def t_outcomes():
    for name in CRAWL_PLUGINS:
        outcome = STATE["outcomes"][name]
        expect(outcome.status == STATUS_OK, f"{name} : {outcome.status} {outcome.detail}")
    stats = STATE["ctx"].data["crawl_stats"]
    return f"{stats['pages']} pages, {stats['scripts']} script(s), {len(STATE['ctx'].endpoints)} endpoints"


def t_discovery():
    eps = STATE["ctx"].endpoints
    for path in ("/about", "/team", "/products", "/files/", "/admin/", "/d1", "/d2", "/d3",
                 "/secret-area/", "/from-sitemap", "/login", "/contact", "/search"):
        expect(key(path) in eps, f"endpoint absent : {path}")
    expect(set(eps[key("/products")].param_names) == {"id", "sort"}, eps[key("/products")].param_names)
    forbidden = ("external.example", "other.example", "mailto", "javascript", "logo.png", "*", ".pdf")
    for item in eps:
        expect(not any(bad in item for bad in forbidden), f"endpoint indésirable : {item}")
    expect(len(STATE["ctx"].data["pages"]) >= 10, "peu de pages")
    expect(STATE["ctx"].data["scripts"] == [STATE["base"] + "/static/app.js"], STATE["ctx"].data["scripts"])
    return "pages, liens, robots.txt, sitemap, formulaires GET"


def t_safety_and_limits():
    hits, eps = STATE["hits"], STATE["ctx"].endpoints
    expect("/logout" not in hits, "lien de déconnexion ouvert")
    expect(key("/logout") in eps, "lien de déconnexion non enregistré")
    expect("/private/delete-all/" not in hits, "chemin dangereux de robots.txt ouvert")
    expect(eps[key("/private/delete-all/")].source == "robots", "source robots")
    expect("/d3" in hits and "/d4" not in hits, "limite de profondeur")
    expect(key("/d4") in eps and key("/d5") not in eps, "enregistrement à la limite")
    expect("/products?id=2" not in hits, "même signature de paramètres revisitée")
    expect("/products?id=1&sort=asc" in hits, "signature différente ignorée")
    expect("/robots.txt" in hits and hits.count("/sitemap.xml") == 1, "robots/sitemap")
    expect(len(hits) == len(set(hits)), f"requêtes en double : {[h for h in hits if hits.count(h) > 1]}")
    return "logout et chemins dangereux jamais ouverts, profondeur et doublons maîtrisés"


def t_crawler_findings():
    findings = STATE["outcomes"]["crawler"].findings
    titles = [f.title for f in findings]
    expect(len(findings) == 2, titles)
    listing = next(f for f in findings if "répertoire" in f.title)
    expect(listing.endpoint.url.endswith("/files/") and listing.confidence.value == "confirmed", listing)
    php = next(f for f in findings if "PHP" in f.title)
    expect(php.endpoint.url.endswith("/about") and "about.php" in php.evidence, php.evidence)
    for finding in findings:
        expect(finding.evidence and finding.request and finding.cwe, finding.title)
    return "listage de répertoire et erreur PHP détectés, aucun faux positif"


def t_forms():
    ctx = STATE["ctx"]
    findings = STATE["outcomes"]["forms_params"].findings
    titles = [f.title for f in findings]
    expect(len(findings) == 7, f"{len(findings)} findings : {titles}")
    expect(sum("en clair" in t for t in titles) == 3, titles)
    expect(sum("méthode GET" in t for t in titles) == 1, titles)
    expect(sum("autre domaine" in t for t in titles) == 1, titles)
    csrf = [f for f in findings if "CSRF" in f.title]
    expect(len(csrf) == 1 and csrf[0].endpoint.url.endswith("/login"), titles)
    upload = [f for f in findings if "fichiers" in f.title]
    expect(len(upload) == 1 and upload[0].parameter == "doc", titles)

    login = ctx.endpoints[key("/login", "POST")]
    expect(login.param_names == ["user", "pass", "next"], login.param_names)
    expect(all(p.location.value == "body" for p in login.params), "emplacement des paramètres")
    expect({p.name: p.sample_value for p in login.params}["next"] == "/home", "valeur d'exemple")
    contact = {p.name: p.sample_value for p in ctx.endpoints[key("/contact", "POST")].params}
    expect(contact["csrf_token"] == "" and contact["ref"] == "42", contact)
    legacy = ctx.endpoints[key("/auth")]
    expect(legacy.param_names == ["u", "p"] and legacy.params[0].location.value == "query", legacy)
    expect(not any("localhost" in item for item in ctx.endpoints), "action hors périmètre enregistrée")
    expect(FAKE_TOKEN not in json.dumps([e.model_dump(mode="json") for e in ctx.endpoints.values()]), "jeton conservé")
    return "7 findings, paramètres typés, jetons non conservés, doublons de formulaires ignorés"


def t_js():
    ctx = STATE["ctx"]
    eps = ctx.endpoints
    expect(eps[key("/api/users")].param_names == ["id"], eps[key("/api/users")].param_names)
    for path, method in (("/api/login", "POST"), ("/api/items/5", "DELETE"), ("/internal/metrics", "GET"),
                         ("/own-absolute", "GET"), ("/api/inline", "GET")):
        expect(key(path, method) in eps, f"route JS absente : {method} {path}")
        expect(eps[key(path, method)].source == "js", f"source de {path}")
    expect(key("/api/login") not in eps, "route POST dupliquée en GET")
    findings = STATE["outcomes"]["js_endpoints"].findings
    titles = [f.title for f in findings]
    expect(len(findings) == 2, titles)
    aws = next(f for f in findings if "AWS" in f.title)
    expect("AKIA****" in aws.evidence and aws.severity.value == "high", aws.evidence)
    expect(any("Source map" in t for t in titles), titles)
    expect(FAKE_KEY not in json.dumps([f.model_dump(mode="json") for f in findings]), "secret en clair")
    expect(STATE["hits"].count("/static/app.js") == 1, "script récupéré plusieurs fois")
    return f"{ctx.data['js_stats']['routes']} routes, secret masqué, source map confirmée"


def t_page_limit():
    server, base = STATE["server"], STATE["base"]
    before = len(server.hits)
    ctx, outcomes = asyncio.run(run_plugins(base, ["crawler"], target=base + "/many"))
    new = server.hits[before:]
    expect(outcomes["crawler"].status == STATUS_OK, outcomes["crawler"].detail)
    pages = [h for h in new if h not in ("/robots.txt", "/sitemap.xml")]
    listed = [h for h in new if h.startswith("/p/")]
    expect(len(pages) <= 60, f"{len(pages)} pages (limite 60)")
    expect(50 <= len(listed) <= 57, f"{len(listed)} pages /p/")
    expect(len(ctx.endpoints) < 1000, len(ctx.endpoints))
    return f"{len(pages)} pages visitées sur 100 liens, limite respectée"


def t_unreachable():
    target = f"http://127.0.0.1:{closed_port()}"
    ctx, outcomes = asyncio.run(run_plugins(target, CRAWL_PLUGINS))
    expect(outcomes["crawler"].status == STATUS_FAILED, outcomes["crawler"])
    expect("aucune page" in outcomes["crawler"].detail, outcomes["crawler"].detail)
    for name in ("forms_params", "js_endpoints"):
        expect(outcomes[name].status == STATUS_SKIPPED, outcomes[name])
    return "cible injoignable : échec signalé, pas de faux « 0 finding »"


def t_non_html():
    server, base = start_server(lambda b: {"/": ("application/json", '{"ok": true}')})
    try:
        ctx, outcomes = asyncio.run(run_plugins(base, CRAWL_PLUGINS))
    finally:
        server.shutdown()
        server.server_close()
    expect(outcomes["crawler"].status == STATUS_OK, outcomes["crawler"])
    expect("pages" not in ctx.data, "pages stockées pour une réponse JSON")
    for name in ("forms_params", "js_endpoints"):
        expect(outcomes[name].status == STATUS_SKIPPED, outcomes[name])
        expect("aucune page HTML analysée" in outcomes[name].detail, outcomes[name].detail)
    return "cible sans HTML : plugins dépendants ignorés avec une raison lisible"


def t_engine_and_reports():
    base = STATE["base"]
    config = ScanConfig(target=base, mode="custom", plugins=CRAWL_PLUGINS, rate=200, timeout=5)
    result = asyncio.run(run_scan_async(config))
    report = build_report(result)
    executed = {item["name"] for item in report["coverage"]["executed"]}
    expect(set(CRAWL_PLUGINS) <= executed, executed)
    expect(report["summary"]["coverage_complete"] is True, report["coverage"]["issues"])
    expect(report["summary"]["by_severity"]["high"] >= 4, report["summary"]["by_severity"])
    expect(any(e["method"] == "DELETE" and e["url"].endswith("/api/items/5")
               for e in report["attack_surface"]["endpoints"]), "endpoint JS absent du rapport")
    rendered = {
        "json": render_json(report),
        "md": render_markdown(report),
        "html": render_html(report),
        "sarif": render_sarif(report),
    }
    for name, text in rendered.items():
        expect(FAKE_KEY not in text, f"secret AWS en clair dans le {name}")
        expect(FAKE_TOKEN not in text, f"jeton CSRF dans le {name}")
    expect("AKIA****" in rendered["md"], "secret masqué absent du Markdown")
    return f"{len(report['findings'])} findings, 4 formats sans fuite de secret"


TESTS = [
    ("parseur HTML", t_html_parser),
    ("plugins chargés et ordonnés", t_registry),
    ("plugins exécutés sans erreur", t_outcomes),
    ("crawler : découverte", t_discovery),
    ("crawler : sécurité et limites", t_safety_and_limits),
    ("crawler : findings", t_crawler_findings),
    ("forms_params", t_forms),
    ("js_endpoints", t_js),
    ("limite de pages", t_page_limit),
    ("cible injoignable", t_unreachable),
    ("cible sans HTML", t_non_html),
    ("moteur et rapports", t_engine_and_reports),
]


def main():
    server, base = start_server(build_pages)
    STATE["server"], STATE["base"] = server, base
    failures = 0
    try:
        out.print(f"[bold]WARDEN[/] tests de l'étape 8  |  labo local : {base}\n")
        ctx, outcomes = asyncio.run(run_plugins(base, CRAWL_PLUGINS))
        STATE.update(ctx=ctx, outcomes=outcomes, hits=list(server.hits))
        for name, func in TESTS:
            started = time.monotonic()
            try:
                detail, status, style = func() or "", "PASS", "green"
            except AssertionError as exc:
                detail, status, style = str(exc) or "assertion échouée", "FAIL", "bold red"
            except Exception as exc:
                detail, status, style = f"{type(exc).__name__}: {exc}", "ERROR", "bold red"
            if status != "PASS":
                failures += 1
            elapsed = time.monotonic() - started
            out.print(f"  [{style}]{status:<5}[/] {escape(name)}  [dim]{escape(str(detail)[:230])} ({elapsed:.2f}s)[/]")
    finally:
        server.shutdown()
        server.server_close()
    out.print()
    if failures:
        out.print(f"[bold red]{failures} test(s) en échec.[/]")
        return 1
    out.print(f"[bold green]Les {len(TESTS)} tests ont réussi.[/]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
