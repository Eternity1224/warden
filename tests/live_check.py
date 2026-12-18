import argparse
import asyncio
import importlib
import inspect
import json
import re
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import warden
from questionary import Choice, Separator
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table
from typer.testing import CliRunner

from warden import __version__
from warden.cli import app
from warden.core.context import Context
from warden.core.engine import run_scan_async
from warden.core.events import (
    ANY,
    FINDING,
    PHASE_STARTED,
    PLUGIN_FAILED,
    PLUGIN_FINISHED,
    PLUGIN_SKIPPED,
    SCAN_FINISHED,
    SCAN_STARTED,
    EventBus,
)
from warden.core.exceptions import (
    ConfigError,
    DependencyCycleError,
    HttpClientError,
    InvalidTargetError,
    PluginError,
    PluginLoadError,
    ScopeViolationError,
)
from warden.core.http.client import HttpClient
from warden.core.http.rate_limiter import RateLimiter
from warden.core.models import (
    Confidence,
    Endpoint,
    Finding,
    Param,
    ParamLocation,
    Severity,
    Target,
)
from warden.core.pipeline import Pipeline
from warden.core.plugins.base import PHASES, Plugin
from warden.core.plugins.loader import build_registry
from warden.core.plugins.registry import PluginRegistry
from warden.core.plugins.resolver import resolve
from warden.core.scheduler import STATUS_FAILED, STATUS_OK, STATUS_SKIPPED, STATUS_TIMEOUT
from warden.core.scope import Scope
from warden.core.settings import MODE_PHASES, ScanConfig, plugins_for_mode
from warden.plugins.config.exposed_files import load_generic_paths
from warden.ui.banner import print_banner
from warden.ui.screens.plugins_screen import _build_choices
from warden.ui.screens.progress_screen import ProgressScreen
from warden.ui.screens.result_screen import show_result
from warden.ui.theme import console as warden_console
from warden.ui.validators import (
    non_empty_validator,
    number_validator,
    proxy_validator,
    resolve_host,
    url_syntax_validator,
    validate_url,
)
from warden.utils.url_tools import (
    extract_host,
    is_valid_hostname,
    query_params,
    resolve_url,
    same_origin,
)

SRC = Path(warden.__file__).resolve().parent
ROOT = SRC.parent.parent
out = Console()

EXPECTED_PLUGINS = {
    "tech_detect": "recon",
    "security_headers": "config",
    "cors": "config",
    "cookies": "config",
    "http_methods": "config",
    "exposed_files": "config",
}

STEP_TITLES = {
    1: "Fondations : modèles, scope, URL",
    2: "Réseau : rate limiter, client HTTP, contexte",
    3: "Système de plugins",
    4: "Interface et CLI",
    5: "Plugins de configuration sur la cible réelle",
    6: "Moteur : events, scheduler, pipeline, engine",
}

STEP_FILES = {
    1: [
        "pyproject.toml",
        "src/warden/__init__.py",
        "src/warden/core/exceptions.py",
        "src/warden/core/models/__init__.py",
        "src/warden/core/models/severity.py",
        "src/warden/core/models/param.py",
        "src/warden/core/models/endpoint.py",
        "src/warden/core/models/target.py",
        "src/warden/core/models/finding.py",
        "src/warden/core/scope.py",
        "src/warden/utils/url_tools.py",
    ],
    2: [
        "src/warden/core/http/rate_limiter.py",
        "src/warden/core/http/client.py",
        "src/warden/core/context.py",
    ],
    3: [
        "src/warden/core/plugins/base.py",
        "src/warden/core/plugins/registry.py",
        "src/warden/core/plugins/loader.py",
        "src/warden/core/plugins/resolver.py",
    ],
    4: [
        "src/warden/core/settings.py",
        "src/warden/cli.py",
        "src/warden/__main__.py",
        "src/warden/ui/theme.py",
        "src/warden/ui/banner.py",
        "src/warden/ui/prompts.py",
        "src/warden/ui/validators.py",
        "src/warden/ui/interactive.py",
        "src/warden/ui/widgets/panels.py",
        "src/warden/ui/widgets/tables.py",
        "src/warden/ui/screens/target_screen.py",
        "src/warden/ui/screens/mode_screen.py",
        "src/warden/ui/screens/plugins_screen.py",
        "src/warden/ui/screens/options_screen.py",
        "src/warden/ui/screens/summary_screen.py",
        "src/warden/ui/screens/progress_screen.py",
        "src/warden/plugins/recon/tech_detect.py",
        "src/warden/plugins/config/security_headers.py",
    ],
    5: [
        "src/warden/plugins/config/cors.py",
        "src/warden/plugins/config/cookies.py",
        "src/warden/plugins/config/http_methods.py",
        "src/warden/plugins/config/exposed_files.py",
        "src/warden/payloads/sensitive_paths.txt",
    ],
    6: [
        "src/warden/core/events.py",
        "src/warden/core/scheduler.py",
        "src/warden/core/pipeline.py",
        "src/warden/core/engine.py",
        "src/warden/core/result.py",
        "src/warden/ui/scan_runner.py",
        "src/warden/ui/screens/result_screen.py",
    ],
}

MUST_HAVE_CONTENT = {"src/warden/__init__.py", "src/warden/core/models/__init__.py"}

EXTERNAL_PLUGINS = textwrap.dedent(
    '''
    from warden.core.plugins.base import Plugin

    class ExtRecon(Plugin):
        name = "ext_recon"
        phase = "recon"

        async def run(self, ctx):
            return []

    class ExtBroken(Plugin):
        name = "ext_broken"
        phase = "nope"

        async def run(self, ctx):
            return []
    '''
)

PIPELINE_PLUGINS = textwrap.dedent(
    '''
    import asyncio
    from warden.core.models import Severity
    from warden.core.plugins.base import Plugin

    class DemoOk(Plugin):
        name = "demo_ok"
        phase = "config"

        async def run(self, ctx):
            return [self.finding("Demo finding", severity=Severity.LOW)]

    class DemoBoom(Plugin):
        name = "demo_boom"
        phase = "config"

        async def run(self, ctx):
            raise RuntimeError("explosion volontaire")

    class DemoSlow(Plugin):
        name = "demo_slow"
        phase = "recon"

        async def run(self, ctx):
            await asyncio.sleep(10)
            return []

    class DemoNeedsParams(Plugin):
        name = "demo_needs_params"
        phase = "vuln"
        requires = ("params",)

        async def run(self, ctx):
            return []

    class DemoParOne(Plugin):
        name = "demo_par_one"
        phase = "config"

        async def run(self, ctx):
            await asyncio.sleep(0.5)
            return []

    class DemoParTwo(Plugin):
        name = "demo_par_two"
        phase = "config"

        async def run(self, ctx):
            await asyncio.sleep(0.5)
            return []
    '''
)

LAB_FILES = {
    "/.env": ("text/plain", "APP_ENV=production\nDB_PASSWORD=supersecret\nSECRET_KEY=abc123\n"),
    "/.git/HEAD": ("text/plain", "ref: refs/heads/main\n"),
    "/phpmyadmin/": ("text/html", "<html>phpMyAdmin login</html>"),
}


class LabHandler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.49"

    def _reply(self, status, body=b"", headers=()):
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in LAB_FILES:
            content_type, body = LAB_FILES[path]
            self._reply(200, body.encode(), [("Content-Type", content_type)])
        elif path == "/":
            headers = [
                ("Content-Type", "text/html"),
                ("Set-Cookie", "sessionid=abc123; Path=/"),
                ("Set-Cookie", "pref=dark; Path=/; SameSite=None"),
            ]
            origin = self.headers.get("Origin")
            if origin:
                headers += [
                    ("Access-Control-Allow-Origin", origin),
                    ("Access-Control-Allow-Credentials", "true"),
                ]
            self._reply(200, b"<html><body>lab</body></html>", headers)
        elif path == "/final":
            self._reply(200, b"final", [("Content-Type", "text/plain")])
        elif path == "/hop":
            self._reply(302, b"", [("Location", "/final")])
        elif path == "/loop":
            self._reply(302, b"", [("Location", "/loop")])
        elif path == "/redir-out":
            self._reply(302, b"", [("Location", "http://evil.invalid/")])
        else:
            self._reply(404, b"not found", [("Content-Type", "text/plain")])

    def do_OPTIONS(self):
        self._reply(204, b"", [("Allow", "GET, HEAD, POST, PUT, DELETE, OPTIONS, TRACE")])

    def do_TRACE(self):
        body = "\r\n".join(f"{key}: {value}" for key, value in self.headers.items()).encode()
        self._reply(200, body, [("Content-Type", "message/http")])

    def log_message(self, *args):
        pass


def start_lab():
    server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def closed_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def expect(condition, message="assertion échouée"):
    if not condition:
        raise AssertionError(message)


def make_plugin(name, phase, **attributes):
    async def run(self, ctx):
        return []

    return type(f"P_{name}", (Plugin,), {"name": name, "phase": phase, "run": run, **attributes})


def titles_of(findings):
    return [finding.title for finding in findings]


class Skip(Exception):
    pass


@dataclass
class Record:
    step: int
    name: str
    status: str
    detail: str
    duration: float


STATUS_STYLES = {"PASS": "green", "FAIL": "bold red", "ERROR": "bold red", "SKIP": "yellow"}


class Suite:
    def __init__(self, only_step, offline):
        self.only_step = only_step
        self.offline = offline
        self.reachable = None
        self.records = []

    async def check(self, step, name, func, live=False, threaded=False):
        if self.only_step is not None and step != self.only_step:
            return
        started = time.monotonic()
        if live and self.offline:
            status, detail = "SKIP", "mode --offline"
        elif live and self.reachable is False:
            status, detail = "SKIP", "cible injoignable"
        else:
            try:
                if threaded:
                    outcome = await asyncio.to_thread(func)
                else:
                    outcome = func()
                    if inspect.isawaitable(outcome):
                        outcome = await outcome
                status, detail = "PASS", str(outcome or "")
            except Skip as exc:
                status, detail = "SKIP", str(exc)
            except AssertionError as exc:
                status, detail = "FAIL", str(exc) or "assertion échouée"
            except Exception as exc:
                status, detail = "ERROR", f"{type(exc).__name__}: {exc}"
        duration = time.monotonic() - started
        self.records.append(Record(step, name, status, detail, duration))
        style = STATUS_STYLES[status]
        line = f"  [{style}]{status:<5}[/] {escape(name)}"
        if detail:
            line += f"  [dim]{escape(detail[:230])}[/]"
        out.print(line)

    def section(self, step):
        if self.only_step is None or self.only_step == step:
            out.print(f"\n[bold cyan]Étape {step}[/]  {STEP_TITLES[step]}")


class LiveScan:
    def __init__(self, args):
        self.args = args
        self.result = None
        self.events = []
        self.error = None

    async def get(self):
        if self.error:
            raise AssertionError(self.error)
        if self.result is None:
            registry, _ = build_registry()
            names = [plugin_cls.name for plugin_cls in plugins_for_mode(registry, "full")]
            config = ScanConfig(
                target=self.args.target,
                mode="full",
                plugins=names,
                include_subdomains=self.args.subdomains,
                rate=self.args.rate,
                timeout=15.0,
                concurrency=3,
            )
            bus = EventBus()
            bus.subscribe(ANY, lambda event, payload: self.events.append((event, payload)))
            try:
                self.result = await run_scan_async(config, registry=registry, bus=bus)
            except Exception as exc:
                self.error = f"le scan réel a échoué : {type(exc).__name__}: {exc}"
                raise AssertionError(self.error) from exc
        return self.result, self.events


def t_files(step):
    missing, empty, broken = [], [], []
    for relative in STEP_FILES[step]:
        path = ROOT / relative
        if not path.is_file():
            missing.append(relative)
            continue
        allowed_empty = relative.endswith("__init__.py") and relative not in MUST_HAVE_CONTENT
        if path.stat().st_size == 0 and not allowed_empty:
            empty.append(relative)
            continue
        if relative.startswith("src/") and relative.endswith(".py"):
            module = relative[4:-3].replace("/", ".").removesuffix(".__init__")
            try:
                importlib.import_module(module)
            except Exception as exc:
                broken.append(f"{module} ({type(exc).__name__}: {exc})")
    problems = []
    if missing:
        problems.append("manquants: " + ", ".join(missing))
    if empty:
        problems.append("vides: " + ", ".join(empty))
    if broken:
        problems.append("import impossible: " + "; ".join(broken))
    expect(not problems, " | ".join(problems))
    return f"{len(STEP_FILES[step])} fichiers présents, non vides, importables"


def t_package_init():
    text = (SRC / "__init__.py").read_text(encoding="utf-8")
    expect("__version__" in text, "__version__ absent de warden/__init__.py")
    expect("import" not in text, "warden/__init__.py ne doit contenir que la version")
    expect(__version__ == "0.1.0", __version__)
    return f"version {__version__}"


def t_target():
    target = Target.from_url("Ouritek.com/path?x=1")
    expect(target.scheme == "https" and target.host == "ouritek.com", repr(target))
    expect(target.port == 443, target.port)
    expect(target.origin == "https://ouritek.com", target.origin)
    expect(Target.from_url("http://ouritek.com:8080").port == 8080, "port explicite perdu")
    return f"{target.url} -> origine {target.origin}"


def t_target_rejections():
    rejected = [
        "",
        "   ",
        "ftp://ouritek.com",
        "https://user:pw@ouritek.com",
        "ouri tek.com",
        "https://",
        "https://ouritek.com:99999",
        "-bad-.com",
    ]
    for value in rejected:
        try:
            Target.from_url(value)
        except InvalidTargetError:
            continue
        raise AssertionError(f"URL acceptée à tort : {value!r}")
    return f"{len(rejected)} entrées invalides refusées"


def t_scope_rules():
    scope = Scope(
        allowed=["ouritek.com", "10.0.0.0/24", "*.example.org"],
        excluded=["admin.ouritek.com"],
    )
    expect(scope.is_allowed("https://ouritek.com/x"), "domaine exact refusé")
    expect(not scope.is_allowed("https://app.ouritek.com"), "sous-domaine accepté sans le flag")
    expect(scope.is_allowed("http://10.0.0.5/"), "IP du CIDR refusée")
    expect(not scope.is_allowed("http://10.0.1.5/"), "IP hors CIDR acceptée")
    expect(scope.is_allowed("https://a.example.org"), "joker refusé")
    expect(not scope.is_allowed("https://example.org"), "joker accepte le domaine nu")
    expect(not scope.is_allowed("ftp://ouritek.com"), "schéma ftp accepté")
    wide = Scope(allowed=["ouritek.com"], excluded=["admin.ouritek.com"], include_subdomains=True)
    expect(wide.is_allowed("https://app.ouritek.com"), "sous-domaine refusé avec le flag")
    expect(not wide.is_allowed("https://admin.ouritek.com"), "exclusion non prioritaire")
    expect(not wide.is_allowed("https://notouritek.com"), "domaine ressemblant accepté")
    expect(not wide.is_allowed("https://ouritek.com.evil.com"), "suffixe trompeur accepté")
    empty = Scope()
    expect(not empty.is_allowed("https://ouritek.com"), "scope vide non refusé")
    try:
        empty.ensure("https://ouritek.com")
    except ScopeViolationError:
        pass
    else:
        raise AssertionError("ensure() n'a pas levé sur un scope vide")
    return "règles, joker, CIDR, exclusions, refus par défaut"


def t_scope_file():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "scope.txt"
        path.write_text(
            "# commentaire\nouritek.com\n\n!admin.ouritek.com\n*.example.org\n", encoding="utf-8"
        )
        scope = Scope.from_file(path, include_subdomains=True)
        expect(scope.allowed == ["ouritek.com", "*.example.org"], scope.allowed)
        expect(scope.excluded == ["admin.ouritek.com"], scope.excluded)
        expect(scope.is_allowed("https://app.ouritek.com"), "fichier de scope mal appliqué")
        expect(not scope.is_allowed("https://admin.ouritek.com"), "exclusion du fichier ignorée")
    try:
        Scope.from_file("/chemin/inexistant/scope.txt")
    except ConfigError:
        pass
    else:
        raise AssertionError("fichier absent non signalé")
    return "fichier de scope, commentaires, exclusions"


def t_endpoint_finding():
    first = Endpoint(
        url="HTTPS://Ouritek.com:443/a?x=1", method="get", params=[Param(name="x")]
    )
    expect(first.url == "https://ouritek.com/a?x=1", first.url)
    expect(first.method == "GET", first.method)
    expect(first.key == "GET|https://ouritek.com/a", first.key)
    second = Endpoint(
        url="https://ouritek.com/a?y=2",
        params=[Param(name="y", location=ParamLocation.BODY)],
    )
    first.merge(second)
    expect(first.param_names == ["x", "y"], first.param_names)
    expect(not first.add_param(Param(name="x")), "paramètre en double accepté")
    one = Finding(plugin="p", title="t", endpoint=first, parameter="x")
    two = Finding(plugin="p", title="t", endpoint=first, parameter="x")
    other = Finding(plugin="p", title="t", endpoint=first, parameter="y")
    expect(one.fingerprint == two.fingerprint, "empreinte instable")
    expect(one.fingerprint != other.fingerprint, "empreinte identique pour un autre paramètre")
    expect(Severity.CRITICAL > Severity.HIGH > Severity.MEDIUM > Severity.LOW > Severity.INFO)
    expect(Confidence.CONFIRMED > Confidence.PROBABLE > Confidence.TENTATIVE)
    return "normalisation, fusion, empreinte, ordre des sévérités"


def t_url_tools():
    expect(is_valid_hostname("ouritek.com"), "hôte valide refusé")
    expect(not is_valid_hostname("bad host"), "hôte invalide accepté")
    expect(extract_host("https://Ouritek.com:8443/x") == "ouritek.com", "extract_host")
    expect(same_origin("https://ouritek.com/a", "https://ouritek.com:443/b"), "same_origin")
    expect(not same_origin("https://ouritek.com", "http://ouritek.com"), "schémas confondus")
    expect(
        resolve_url("https://ouritek.com/a/b", "../c?z=1") == "https://ouritek.com/c?z=1",
        "resolve_url",
    )
    expect(query_params("https://x.com/?a=1&b=") == [("a", "1"), ("b", "")], "query_params")
    return "hôtes, origines, résolution, query string"


async def t_rate_limiter():
    limiter = RateLimiter(rate=5)
    started = time.monotonic()
    for _ in range(10):
        await limiter.acquire()
    elapsed = time.monotonic() - started
    expect(0.7 <= elapsed <= 1.6, f"10 acquisitions à 5/s : {elapsed:.2f}s (attendu ~1.0s)")
    disabled = RateLimiter(rate=0)
    started = time.monotonic()
    for _ in range(10):
        await disabled.acquire()
    expect(time.monotonic() - started < 0.1, "rate=0 devrait désactiver la limite")
    shared = RateLimiter(rate=10, burst=1)
    started = time.monotonic()
    await asyncio.gather(*(shared.acquire() for _ in range(6)))
    shared_elapsed = time.monotonic() - started
    expect(0.35 <= shared_elapsed <= 1.2, f"limite partagée : {shared_elapsed:.2f}s (attendu ~0.5s)")
    return f"5/s -> {elapsed:.2f}s, 6 tâches partagées -> {shared_elapsed:.2f}s"


async def t_client_scope():
    async with HttpClient(Scope(allowed=["ouritek.com"]), rate=0) as http:
        for url in ("https://evil.invalid/", "ftp://ouritek.com/"):
            try:
                await http.get(url)
            except ScopeViolationError:
                continue
            raise AssertionError(f"requête hors scope autorisée : {url}")
        expect(http.request_count == 0, f"{http.request_count} requête(s) envoyée(s)")
        expect(http.blocked_count == 2, f"blocked_count={http.blocked_count}")
    async with HttpClient(Scope(), rate=0) as http:
        try:
            await http.get("https://ouritek.com/")
        except ScopeViolationError:
            return "hors scope et scope vide : aucune requête envoyée"
        raise AssertionError("scope vide non bloquant")


async def t_client_retries():
    scope = Scope(allowed=["127.0.0.1"])
    async with HttpClient(scope, rate=0, retries=2, timeout=2) as http:
        try:
            await http.get(f"http://127.0.0.1:{closed_port()}/")
        except HttpClientError:
            pass
        else:
            raise AssertionError("une connexion refusée n'a pas levé d'erreur")
        expect(http.request_count == 3, f"{http.request_count} tentatives (attendu 3)")
    return "3 tentatives puis HttpClientError"


async def t_client_breaker():
    scope = Scope(allowed=["127.0.0.1"])
    url = f"http://127.0.0.1:{closed_port()}/"
    async with HttpClient(
        scope, rate=0, retries=0, timeout=2, failure_limit=3, cooldown=60
    ) as http:
        for _ in range(3):
            try:
                await http.get(url)
            except HttpClientError:
                pass
        sent = http.request_count
        expect(sent == 3, f"{sent} requêtes envoyées (attendu 3)")
        try:
            await http.get(url)
        except HttpClientError as exc:
            expect("not sent" in str(exc), str(exc))
        else:
            raise AssertionError("le disjoncteur n'a pas bloqué la requête")
        expect(http.request_count == sent, "une requête est partie malgré le disjoncteur")
        expect(http.network_errors == 3, f"network_errors={http.network_errors}")
    return "ouverture après 3 échecs, requêtes suivantes refusées sans réseau"


async def t_client_redirects(lab):
    scope = Scope(allowed=["127.0.0.1"])
    async with HttpClient(scope, rate=0, max_redirects=3) as http:
        response = await http.get(f"{lab}/hop")
        expect(response.status_code == 200 and response.url.path == "/final", "redirection interne")
        response = await http.get(f"{lab}/hop", follow_redirects=False)
        expect(response.status_code == 302, "follow_redirects=False ignoré")
        response = await http.get(f"{lab}/redir-out")
        expect(response.status_code == 302, "redirection hors scope suivie")
        expect("evil.invalid" in response.headers["location"], "en-tête Location altéré")
        expect(http.blocked_count == 1, f"blocked_count={http.blocked_count}")
        try:
            await http.get(f"{lab}/loop")
        except HttpClientError as exc:
            expect("redirect" in str(exc).lower(), str(exc))
        else:
            raise AssertionError("boucle de redirections non détectée")
    return "interne suivie, externe bloquée, boucle détectée"


async def t_context():
    target = Target.from_url("https://ouritek.com")
    scope = Scope(allowed=["ouritek.com"])
    async with HttpClient(scope, rate=0) as http:
        ctx = Context(target=target, scope=scope, http=http)
        expect(ctx.add_endpoint(Endpoint(url="https://ouritek.com/s?q=1")), "ajout refusé")
        expect(not ctx.add_endpoint(Endpoint(url="https://ouritek.com/s?page=2")), "pas de fusion")
        expect(not ctx.add_endpoint(Endpoint(url="https://evil.com/x")), "endpoint hors scope")
        expect(len(ctx.endpoints) == 1, f"{len(ctx.endpoints)} endpoints")
        names = sorted(next(iter(ctx.endpoints.values())).param_names)
        expect(names == ["page", "q"], names)
        ctx.add_technology("nginx")
        ctx.add_technology("nginx", "1.25")
        ctx.add_technology("nginx")
        expect(ctx.technologies["nginx"] == "1.25", ctx.technologies)
        expect(ctx.add_subdomain("API.Ouritek.com."), "sous-domaine non ajouté")
        expect(not ctx.add_subdomain("api.ouritek.com"), "sous-domaine en double")
        expect(ctx.provides("endpoints") and ctx.provides("params"), "provides endpoints/params")
        expect(ctx.provides("tech:NGINX") and not ctx.provides("tech:apache"), "provides tech")
        expect(ctx.provides("subdomains") and not ctx.provides("custom"), "provides subdomains")
        ctx.data["custom"] = 1
        expect(ctx.provides("custom"), "provides data")
        endpoint = next(iter(ctx.endpoints.values()))
        low = Finding(plugin="p", title="T", severity=Severity.LOW, endpoint=endpoint)
        high = Finding(
            plugin="p",
            title="T",
            severity=Severity.HIGH,
            confidence=Confidence.PROBABLE,
            endpoint=endpoint,
        )
        expect(ctx.add_finding(low), "premier finding refusé")
        expect(not ctx.add_finding(high), "doublon compté comme nouveau")
        expect(len(ctx.findings) == 1 and ctx.findings_sorted()[0].severity == Severity.HIGH, "mise à niveau")
        expect(not ctx.add_finding(low), "doublon")
        expect(ctx.findings_sorted()[0].severity == Severity.HIGH, "rétrogradation du finding")
        critical = Finding(plugin="p", title="Autre", severity=Severity.CRITICAL, endpoint=endpoint)
        ctx.add_finding(critical)
        expect(ctx.findings_sorted()[0].severity == Severity.CRITICAL, "tri par sévérité")
    return "dédup, fusion, params de query, technologies, provides, tri"


async def t_live_get(args, suite):
    host = Target.from_url(args.target).host
    scope = Scope.from_targets([host], include_subdomains=args.subdomains)
    async with HttpClient(scope, rate=args.rate, timeout=15) as http:
        started = time.monotonic()
        response = await http.get(args.target)
        elapsed = time.monotonic() - started
        expect(100 <= response.status_code < 600, f"statut {response.status_code}")
        expect(http.request_count >= 1, "compteur de requêtes")
        return (
            f"HTTP {response.status_code}, {len(response.content)} octets, "
            f"{elapsed * 1000:.0f} ms, url finale {response.url}, "
            f"serveur {response.headers.get('server', 'non communiqué')}"
        )


async def t_live_http_redirect(args):
    host = Target.from_url(args.target).host
    scope = Scope.from_targets([host], include_subdomains=args.subdomains)
    async with HttpClient(scope, rate=args.rate, timeout=10, retries=0) as http:
        try:
            response = await http.get(f"http://{host}/", follow_redirects=False)
        except HttpClientError:
            return "port 80 injoignable (aucun trafic en clair)"
        location = response.headers.get("location", "")
        if response.status_code in (301, 302, 307, 308) and location.startswith("https://"):
            return f"HTTP {response.status_code} redirige vers {location}"
        return f"HTTP {response.status_code} sans redirection vers HTTPS (à examiner)"


def t_builtin_plugins():
    registry, report = build_registry()
    expect(not report.errors, f"erreurs de chargement : {report.errors}")
    missing = set(EXPECTED_PLUGINS) - set(registry.names())
    expect(not missing, f"plugins manquants : {sorted(missing)}")
    for name, phase in EXPECTED_PLUGINS.items():
        plugin_cls = registry.get(name)
        plugin_cls.validate()
        expect(plugin_cls.phase == phase, f"{name} : phase {plugin_cls.phase} au lieu de {phase}")
        expect(plugin_cls.description, f"{name} : description vide")
        expect(not plugin_cls.intrusive, f"{name} ne devrait pas être intrusif")
    expect(registry.names() == [p.name for p in registry.all()], "ordre incohérent")
    phases = [PHASES.index(p.phase) for p in registry.all()]
    expect(phases == sorted(phases), "plugins non triés par phase")
    return f"{len(registry)} plugins : {', '.join(registry.names())}"


def t_registry_select():
    registry = PluginRegistry()
    safe = make_plugin("safe_one", "config")
    risky = make_plugin("risky_one", "vuln", intrusive=True)
    early = make_plugin("early_one", "recon")
    for plugin_cls in (safe, risky, early):
        registry.register(plugin_cls)
    registry.register(safe)
    expect(len(registry) == 3, "enregistrement idempotent")
    expect(registry.names() == ["early_one", "safe_one", "risky_one"], registry.names())
    expect([p.name for p in registry.select()] == ["early_one", "safe_one"], "intrusifs non exclus")
    expect(len(registry.select(allow_intrusive=True)) == 3, "allow_intrusive")
    expect([p.name for p in registry.select(phases=["config"])] == ["safe_one"], "filtre de phase")
    expect([p.name for p in registry.select(names=["risky_one"])] == ["risky_one"], "choix explicite")
    for action in (
        lambda: registry.select(names=["inconnu"]),
        lambda: registry.select(phases=["nope"]),
    ):
        try:
            action()
        except PluginError:
            continue
        raise AssertionError("sélection invalide acceptée")
    try:
        registry.register(make_plugin("safe_one", "config"))
    except PluginLoadError:
        pass
    else:
        raise AssertionError("nom en double accepté")
    for bad in (make_plugin("BadName", "config"), make_plugin("good_name", "nope")):
        try:
            registry.register(bad)
        except PluginLoadError:
            continue
        raise AssertionError(f"plugin invalide accepté : {bad.name}")
    return "tri, filtres, intrusifs, doublons, validation"


def t_resolver():
    recon = make_plugin("r_one", "recon")
    headers = make_plugin("c_headers", "config")
    cors = make_plugin("c_cors", "config", after=("c_headers",))
    free = make_plugin("c_free", "config")
    vuln = make_plugin("v_one", "vuln")
    plan = [[p.name for p in batch] for batch in resolve([vuln, cors, headers, free, recon])]
    expect(plan == [["r_one"], ["c_free", "c_headers"], ["c_cors"], ["v_one"]], plan)
    first = make_plugin("loop_a", "config", after=("loop_b",))
    second = make_plugin("loop_b", "config", after=("loop_a",))
    try:
        resolve([first, second])
    except DependencyCycleError:
        pass
    else:
        raise AssertionError("cycle non détecté")
    early = make_plugin("early_dep", "recon", after=("late_one",))
    late = make_plugin("late_one", "vuln")
    try:
        resolve([early, late])
    except PluginError:
        pass
    else:
        raise AssertionError("dépendance vers une phase ultérieure acceptée")
    return f"lots {plan}, cycle et dépendance invalide refusés"


def t_loader_external():
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "ext.py").write_text(EXTERNAL_PLUGINS, encoding="utf-8")
        Path(tmp, "bad_syntax.py").write_text("def (:\n", encoding="utf-8")
        registry, report = build_registry([tmp, "/dossier/inexistant"])
    expect("ext_recon" in registry, "plugin externe non chargé")
    expect("ext_broken" not in registry, "plugin invalide enregistré")
    expect(len(report.errors) == 3, f"{len(report.errors)} erreur(s) au lieu de 3 : {report.errors}")
    expect(set(EXPECTED_PLUGINS) <= set(registry.names()), "plugins internes perdus")
    return "externe chargé, 3 erreurs isolées sans bloquer le reste"


async def t_requirements():
    target = Target.from_url("https://ouritek.com")
    scope = Scope(allowed=["ouritek.com"])
    needy = make_plugin("needy", "vuln", requires=("endpoints", "params", "tech:nginx"))
    async with HttpClient(scope, rate=0) as http:
        ctx = Context(target=target, scope=scope, http=http)
        expect(needy.missing_requirements(ctx) == ["endpoints", "params", "tech:nginx"], "avant")
        ctx.add_endpoint(Endpoint(url="https://ouritek.com/s?q=1"))
        expect(needy.missing_requirements(ctx) == ["tech:nginx"], "après endpoint")
        ctx.add_technology("Nginx", "1.2")
        expect(needy.missing_requirements(ctx) == [], "après techno")
    meta = needy.meta()
    expect(meta.phase == "vuln" and meta.requires == ("endpoints", "params", "tech:nginx"), meta)
    return "prérequis évalués dynamiquement"


def t_validators():
    expect(url_syntax_validator("ouritek.com") is True, "domaine nu")
    expect(url_syntax_validator("https://ouritek.com/") is True, "URL complète")
    for bad in ("", "ftp://x.com", "exa mple.com"):
        expect(isinstance(url_syntax_validator(bad), str), f"accepté : {bad!r}")
    validate = number_validator(0.1, 200)
    expect(validate("5") is True and validate("5,5") is True, "nombre valide refusé")
    expect(isinstance(validate("abc"), str) and isinstance(validate("500"), str), "nombre invalide")
    expect(proxy_validator("") is True and proxy_validator("http://127.0.0.1:8080") is True, "proxy")
    expect(isinstance(proxy_validator("foo"), str), "proxy invalide")
    expect(isinstance(proxy_validator("http://x:abc"), str), "port de proxy invalide")
    expect(non_empty_validator("x") is True and isinstance(non_empty_validator("  "), str), "non vide")
    expect(resolve_host("127.0.0.1") == ["127.0.0.1"], "résolution d'une IP")
    return "URL, nombres, proxy, champ vide"


def t_scan_config():
    base = {"target": "https://ouritek.com/", "plugins": ["cors"]}
    config = ScanConfig(**base)
    config.validate()
    scope = config.build_scope()
    expect(scope.is_allowed("https://ouritek.com/x"), "cible hors de son propre scope")
    expect(not scope.is_allowed("https://app.ouritek.com"), "sous-domaines inclus par défaut")
    expect(ScanConfig(**base, include_subdomains=True).build_scope().is_allowed("https://app.ouritek.com"), "flag sous-domaines")
    json.dumps(config.to_dict())
    invalid = [{"mode": "bogus"}, {"plugins": []}, {"formats": ["pdf"]}, {"formats": []}, {"rate": 0}]
    for overrides in invalid:
        try:
            ScanConfig(**{**base, **overrides}).validate()
        except ConfigError:
            continue
        raise AssertionError(f"configuration invalide acceptée : {overrides}")
    return "validation, scope dérivé, export JSON"


def t_modes():
    registry, _ = build_registry()
    passive = {p.phase for p in plugins_for_mode(registry, "passive")}
    config_only = {p.phase for p in plugins_for_mode(registry, "config-only")}
    full = plugins_for_mode(registry, "full")
    expect(passive == {"recon"}, passive)
    expect(config_only == {"config"}, config_only)
    expect({"recon", "config"} <= {p.phase for p in full}, "mode full incomplet")
    expect(not any(p.intrusive for p in full), "intrusifs dans le mode full par défaut")
    try:
        plugins_for_mode(registry, "bogus")
    except ConfigError:
        pass
    else:
        raise AssertionError("mode inconnu accepté")
    return f"passive={sorted(passive)}, config-only={sorted(config_only)}, full={len(full)} plugins"


def t_banner():
    with warden_console.capture() as capture:
        print_banner()
    text = capture.get()
    expect("Detection Engine" in text, "bannière sans slogan")
    return "bannière rendue"


def t_plugin_choices():
    registry, _ = build_registry()
    candidates = registry.select(phases=MODE_PHASES["full"], allow_intrusive=True)
    choices = _build_choices(candidates, preselect=True)
    entries = [
        item for item in choices if isinstance(item, Choice) and not isinstance(item, Separator)
    ]
    separators = [item for item in choices if isinstance(item, Separator)]
    expect(len(entries) == len(candidates), "un plugin manque dans la liste")
    phases = {p.phase for p in candidates}
    expect(len(separators) == len(phases), f"{len(separators)} séparateurs pour {len(phases)} phases")
    expect(all(c.checked for c in entries if not registry.get(c.value).intrusive), "préselection")
    expect(not any(c.checked for c in entries if registry.get(c.value).intrusive), "intrusif coché")
    expect(not any(c.checked for c in _build_choices(candidates, preselect=False)), "mode custom")
    return f"{len(entries)} choix groupés en {len(separators)} phases"


def t_progress_screen():
    with warden_console.capture() as capture:
        with ProgressScreen(3) as screen:
            screen.start_phase("recon")
            screen.plugin_started("alpha")
            screen.plugin_done("alpha", 1)
            screen.finding(Finding(plugin="alpha", title="Titre de test", severity=Severity.HIGH))
            screen.plugin_skipped("beta", "raison du skip")
            screen.plugin_failed("gamma", "erreur gamma")
    text = capture.get()
    expect("Titre de test" in text, "finding non affiché")
    expect("raison du skip" in text and "erreur gamma" in text, "statuts non affichés")
    expect(screen.findings_count == 1, screen.findings_count)
    return "progression, findings, ignorés, erreurs"


def plain(text):
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def t_cli():
    runner = CliRunner()

    def run(*arguments):
        result = runner.invoke(app, list(arguments))
        return result.exit_code, plain(result.output)

    code, output = run("--version")
    expect(code == 0 and __version__ in output, output)
    code, output = run("plugins")
    expect(code == 0, output)
    for name in EXPECTED_PLUGINS:
        expect(name in output, f"{name} absent de `warden plugins`")
    code, output = run("scan", "ouritek.com", "--plugins", "nimporte", "--yes")
    expect(code == 2 and "unknown plugin" in output.lower(), f"code {code} : {output}")
    code, output = run("scan", "ftp://ouritek.com", "--yes")
    expect(code == 2, f"ftp accepté (code {code}) : {output}")
    code, output = run("scan", "ouritek.com", "--format", "pdf", "--plugins", "cors", "--yes")
    expect(code == 2, f"format invalide accepté (code {code}) : {output}")
    with tempfile.TemporaryDirectory() as tmp:
        scope_file = Path(tmp) / "scope.txt"
        scope_file.write_text("autre.example\n", encoding="utf-8")
        code, output = run(
            "scan", "ouritek.com", "--scope", str(scope_file), "--plugins", "cors", "--yes"
        )
    expect(code == 2, f"cible hors scope acceptée (code {code}) : {output}")
    return "--version, plugins, plugin inconnu, ftp, format, hors scope"


def t_python_m():
    completed = subprocess.run(
        [sys.executable, "-m", "warden", "--version"], capture_output=True, text=True, timeout=60
    )
    expect(completed.returncode == 0 and __version__ in completed.stdout, completed.stderr or completed.stdout)
    return completed.stdout.strip()


def t_validate_live(args, suite):
    result = validate_url(args.target)
    if not result.ok:
        suite.reachable = False
        raise AssertionError(result.message)
    suite.reachable = True
    expect(result.addresses, "aucune adresse résolue")
    expect(result.status_code is not None, "pas de statut HTTP")
    return (
        f"HTTP {result.status_code}, {', '.join(result.addresses)}, "
        f"{result.elapsed * 1000:.0f} ms, serveur {result.server or 'non communiqué'}, TLS valide"
    )


def t_validate_dns_failure():
    result = validate_url("domaine-inexistant-warden.invalid")
    expect(not result.ok, "un domaine inexistant a été accepté")
    expect("résoudre" in result.message, result.message)
    return result.message


async def t_pipeline_robustness():
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "demo_step6.py").write_text(PIPELINE_PLUGINS, encoding="utf-8")
        registry, report = build_registry([tmp])
    expect(not report.errors, report.errors)
    names = ["demo_ok", "demo_boom", "demo_slow", "demo_needs_params"]
    events = []
    bus = EventBus()
    bus.subscribe(ANY, lambda event, payload: events.append((event, payload)))
    target = Target.from_url("http://127.0.0.1:9")
    scope = Scope.from_targets([target.host])
    async with HttpClient(scope, rate=0) as http:
        ctx = Context(target=target, scope=scope, http=http)
        ctx.add_endpoint(Endpoint(url=target.url))
        outcomes = await Pipeline(ctx, registry.select(names=names), bus, plugin_timeout=1.0).run()
        by_name = {outcome.name: outcome for outcome in outcomes}
        expect(by_name["demo_ok"].status == STATUS_OK, by_name["demo_ok"])
        expect(by_name["demo_boom"].status == STATUS_FAILED, by_name["demo_boom"])
        expect("explosion volontaire" in by_name["demo_boom"].detail, by_name["demo_boom"].detail)
        expect(by_name["demo_slow"].status == STATUS_TIMEOUT, by_name["demo_slow"])
        expect(0.9 <= by_name["demo_slow"].duration <= 2.5, f"{by_name['demo_slow'].duration:.2f}s")
        expect(by_name["demo_needs_params"].status == STATUS_SKIPPED, by_name["demo_needs_params"])
        expect("paramètre" in by_name["demo_needs_params"].detail, by_name["demo_needs_params"].detail)
        expect(ctx.executed == ["demo_ok"], ctx.executed)
        expect(list(ctx.skipped) == ["demo_needs_params"], ctx.skipped)
    phases = [payload["phase"] for event, payload in events if event == PHASE_STARTED]
    expect(phases == ["recon", "config", "vuln"], phases)
    kinds = [event for event, _ in events]
    expect(kinds.count(FINDING) == 1, f"{kinds.count(FINDING)} événement(s) finding")
    terminal = [e for e in kinds if e in (PLUGIN_FINISHED, PLUGIN_FAILED, PLUGIN_SKIPPED)]
    expect(len(terminal) == 4, f"{len(terminal)} événement(s) de fin de plugin")
    return "plantage, timeout et prérequis manquant isolés, phases dans l'ordre"


async def t_pipeline_parallel():
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "demo_step6b.py").write_text(PIPELINE_PLUGINS, encoding="utf-8")
        registry, _ = build_registry([tmp])
    target = Target.from_url("http://127.0.0.1:9")
    scope = Scope.from_targets([target.host])
    async with HttpClient(scope, rate=0) as http:
        ctx = Context(target=target, scope=scope, http=http)
        selected = registry.select(names=["demo_par_one", "demo_par_two"])
        started = time.monotonic()
        await Pipeline(ctx, selected, EventBus()).run()
        elapsed = time.monotonic() - started
    expect(elapsed < 0.95, f"{elapsed:.2f}s : exécution séquentielle (attendu ~0.5s)")
    return f"2 plugins de 0,5 s en parallèle : {elapsed:.2f}s"


def t_event_bus():
    bus = EventBus()
    seen = []
    bus.subscribe("a", lambda event, payload: seen.append(("a", payload)))

    def failing(event, payload):
        raise RuntimeError("handler défaillant")

    bus.subscribe("a", failing)
    bus.subscribe(ANY, lambda event, payload: seen.append(("any", event)))
    bus.emit("a", value=1)
    bus.emit("b")
    expect(seen == [("a", {"value": 1}), ("any", "a"), ("any", "b")], seen)
    return "abonnements, joker, handler défaillant isolé"


async def t_engine_scope_guard(lab):
    with tempfile.TemporaryDirectory() as tmp:
        scope_file = Path(tmp) / "scope.txt"
        scope_file.write_text("autre.example\n", encoding="utf-8")
        config = ScanConfig(target=lab, plugins=["cors"], scope_file=scope_file)
        try:
            await run_scan_async(config)
        except ScopeViolationError:
            return "scan refusé avant toute requête"
    raise AssertionError("le moteur a accepté une cible hors scope")


async def t_engine_lab(lab):
    names = list(EXPECTED_PLUGINS)
    config = ScanConfig(
        target=lab, mode="config-only", plugins=names, rate=100, timeout=5, concurrency=5
    )
    result = await run_scan_async(config)
    failed = [f"{o.name}: {o.detail}" for o in result.outcomes if o.status != STATUS_OK]
    expect(not failed, f"plugins en échec : {failed}")
    expect(len(result.outcomes) == len(names), f"{len(result.outcomes)} plugins exécutés")
    titles = titles_of(result.findings)
    expected = {
        "technologies": "Technologies détectées",
        "CSP": "Content-Security-Policy",
        "CORS arbitraire": "arbitraire",
        "CORS null": "null",
        "cookie HttpOnly": "HttpOnly",
        "cookie SameSite=None": "SameSite=None",
        "PUT": "PUT",
        "TRACE": "TRACE",
        ".env": ".env",
        "Git": "Git",
        "phpMyAdmin": "phpMyAdmin",
    }
    absent = [label for label, needle in expected.items() if not any(needle in t for t in titles)]
    expect(not absent, f"findings attendus absents : {absent}")
    expect(not any("Strict-Transport-Security" in t for t in titles), "HSTS exigé sur du HTTP")
    expect("Apache" in result.technologies, result.technologies)
    for finding in result.findings:
        blob = " ".join([finding.evidence, finding.request, finding.response, finding.description])
        expect("supersecret" not in blob, f"secret du .env divulgué dans : {finding.title}")
        if finding.plugin == "cookies":
            expect("abc123" not in blob and "****" in blob, f"cookie non masqué : {finding.title}")
    ranks = [finding.severity.rank for finding in result.findings]
    expect(ranks == sorted(ranks, reverse=True), "findings non triés")
    expect(len({finding.fingerprint for finding in result.findings}) == len(result.findings), "doublons")
    expect(sum(result.severity_counts().values()) == len(result.findings), "compteurs incohérents")
    expect(result.request_count > 10 and result.endpoints and result.duration > 0, "métriques")
    json.dumps(result.config)
    return (
        f"{len(result.findings)} findings, {result.request_count} requêtes, "
        f"{len(result.endpoints)} endpoints, secrets masqués"
    )


def make_live_plugin_check(name, live_scan):
    async def check():
        result, _ = await live_scan.get()
        outcome = next((o for o in result.outcomes if o.name == name), None)
        expect(outcome is not None, "plugin absent du scan")
        expect(outcome.status == STATUS_OK, f"{outcome.status} : {outcome.detail}")
        findings = outcome.findings
        for finding in findings:
            expect(isinstance(finding, Finding) and finding.plugin == name, f"origine {finding.plugin}")
            expect(finding.title and finding.evidence and finding.request, f"incomplet : {finding.title}")
            expect(isinstance(finding.severity, Severity), "sévérité invalide")
            expect(isinstance(finding.confidence, Confidence), "confiance invalide")
            expect(finding.endpoint is not None, f"sans endpoint : {finding.title}")
        if name == "cookies":
            expect(all("****" in f.evidence for f in findings), "valeur de cookie non masquée")
        if name == "http_methods":
            risky = [f for f in findings if "PUT" in f.title or "DELETE" in f.title]
            expect(all(f.confidence == Confidence.TENTATIVE for f in risky), "PUT/DELETE non testés activement")
        if name == "exposed_files":
            tentative = [f for f in findings if f.confidence == Confidence.TENTATIVE]
            limit = len(load_generic_paths()) // 2
            expect(len(tentative) <= limit, f"{len(tentative)} trouvailles génériques : faux 404 probable ?")
        summary = ", ".join(titles_of(findings)[:3])
        more = f" (+{len(findings) - 3})" if len(findings) > 3 else ""
        return f"{len(findings)} finding(s), {outcome.duration:.1f}s" + (f" : {summary}{more}" if findings else "")

    return check


async def t_live_result(live_scan):
    result, _ = await live_scan.get()
    bad = [f"{o.name}: {o.status} {o.detail}" for o in result.outcomes if o.status in (STATUS_FAILED, STATUS_TIMEOUT)]
    expect(not bad, f"plugins en échec : {bad}")
    expect(result.endpoints, "aucun endpoint")
    expect(result.request_count >= 5, f"{result.request_count} requêtes")
    ranks = [finding.severity.rank for finding in result.findings]
    expect(ranks == sorted(ranks, reverse=True), "findings non triés")
    expect(len({f.fingerprint for f in result.findings}) == len(result.findings), "doublons")
    expect(sum(result.severity_counts().values()) == len(result.findings), "compteurs incohérents")
    json.dumps(result.config)
    counts = {key: value for key, value in result.severity_counts().items() if value}
    return (
        f"{result.duration:.1f}s, {result.request_count} requêtes, {result.blocked_count} bloquée(s), "
        f"{len(result.endpoints)} endpoints, findings {counts or 'aucun'}"
    )


async def t_live_events(live_scan):
    result, events = await live_scan.get()
    kinds = [event for event, _ in events]
    expect(kinds[0] == SCAN_STARTED and kinds[-1] == SCAN_FINISHED, "début/fin du scan")
    expect(kinds.count(SCAN_STARTED) == 1 and kinds.count(SCAN_FINISHED) == 1, "événements dupliqués")
    planned = next(payload for event, payload in events if event == SCAN_STARTED)["plugins"]
    finished = [
        payload["name"]
        for event, payload in events
        if event in (PLUGIN_FINISHED, PLUGIN_FAILED, PLUGIN_SKIPPED)
    ]
    expect(sorted(finished) == sorted(planned), f"{sorted(finished)} != {sorted(planned)}")
    phases = [payload["phase"] for event, payload in events if event == PHASE_STARTED]
    expect(phases == sorted(set(phases), key=PHASES.index), f"ordre des phases : {phases}")
    expect(kinds.count(FINDING) == len(result.findings), "événements finding incohérents")
    return f"{len(events)} événements, phases {phases}"


async def t_live_result_screen(live_scan):
    result, _ = await live_scan.get()
    with warden_console.capture() as capture:
        show_result(result)
    text = capture.get()
    expect("Résultat du scan" in text, "panneau de résultat absent")
    expect(result.target in text, "cible absente de l'affichage")
    return "panneau de résultat rendu"


def render_summary(records):
    table = Table(box=box.SIMPLE_HEAD, header_style="bold cyan")
    table.add_column("Étape")
    table.add_column("Tests", justify="right")
    table.add_column("OK", justify="right", style="green")
    table.add_column("Échecs", justify="right", style="red")
    table.add_column("Ignorés", justify="right", style="yellow")
    for step, title in STEP_TITLES.items():
        rows = [record for record in records if record.step == step]
        if not rows:
            continue
        passed = sum(1 for r in rows if r.status == "PASS")
        failed = sum(1 for r in rows if r.status in ("FAIL", "ERROR"))
        skipped = sum(1 for r in rows if r.status == "SKIP")
        table.add_row(f"{step}. {title}", str(len(rows)), str(passed), str(failed), str(skipped))
    out.print()
    out.print(table)


def parse_args():
    parser = argparse.ArgumentParser(description="Tests de bout en bout de WARDEN")
    parser.add_argument("target", nargs="?", default="https://ouritek.com/")
    parser.add_argument("--offline", action="store_true", help="ignore les tests sur la cible réelle")
    parser.add_argument("--step", type=int, choices=range(1, 7), help="ne lance qu'une étape")
    parser.add_argument("--rate", type=float, default=4.0, help="requêtes par seconde vers la cible")
    parser.add_argument("--subdomains", action="store_true", help="inclut les sous-domaines au scope")
    return parser.parse_args()


async def main(args):
    suite = Suite(args.step, args.offline)
    live_scan = LiveScan(args)
    server, lab = start_lab()
    out.print(f"[bold]WARDEN[/] tests de bout en bout  |  cible réelle : {escape(args.target)}  |  labo local : {lab}")
    if args.offline:
        out.print("[yellow]mode --offline : les tests sur la cible réelle seront ignorés[/]")

    try:
        suite.section(1)
        await suite.check(1, "fichiers présents, non vides, importables", lambda: t_files(1))
        await suite.check(1, "warden/__init__.py ne contient que la version", t_package_init)
        await suite.check(1, "Target : normalisation", t_target)
        await suite.check(1, "Target : URL invalides refusées", t_target_rejections)
        await suite.check(1, "Scope : règles et refus par défaut", t_scope_rules)
        await suite.check(1, "Scope : fichier avec exclusions", t_scope_file)
        await suite.check(1, "Endpoint et Finding", t_endpoint_finding)
        await suite.check(1, "outils d'URL", t_url_tools)

        suite.section(2)
        await suite.check(2, "fichiers présents, non vides, importables", lambda: t_files(2))
        await suite.check(2, "RateLimiter : débit et partage", t_rate_limiter)
        await suite.check(2, "HttpClient : scope bloque avant le réseau", t_client_scope)
        await suite.check(2, "HttpClient : retries sur erreur réseau", t_client_retries)
        await suite.check(2, "HttpClient : disjoncteur réseau", t_client_breaker)
        await suite.check(2, "HttpClient : redirections contrôlées", lambda: t_client_redirects(lab))
        await suite.check(2, "Context : état partagé", t_context)
        await suite.check(2, "requête réelle vers la cible", lambda: t_live_get(args, suite), live=True)
        await suite.check(2, "redirection HTTP vers HTTPS", lambda: t_live_http_redirect(args), live=True)

        suite.section(3)
        await suite.check(3, "fichiers présents, non vides, importables", lambda: t_files(3))
        await suite.check(3, "plugins internes chargés et valides", t_builtin_plugins)
        await suite.check(3, "registry : sélection et validation", t_registry_select)
        await suite.check(3, "resolver : lots, cycles, phases", t_resolver)
        await suite.check(3, "loader : dossier externe et erreurs isolées", t_loader_external)
        await suite.check(3, "prérequis des plugins", t_requirements)

        suite.section(4)
        await suite.check(4, "fichiers présents, non vides, importables", lambda: t_files(4))
        await suite.check(4, "validateurs de saisie", t_validators)
        await suite.check(4, "ScanConfig", t_scan_config)
        await suite.check(4, "modes de scan", t_modes)
        await suite.check(4, "bannière", t_banner)
        await suite.check(4, "écran de sélection des plugins", t_plugin_choices)
        await suite.check(4, "écran de progression", t_progress_screen)
        await suite.check(4, "CLI : commandes et erreurs", t_cli, threaded=True)
        await suite.check(4, "python -m warden", t_python_m, threaded=True)
        await suite.check(4, "DNS : domaine inexistant refusé", t_validate_dns_failure, live=True, threaded=True)
        await suite.check(
            4, "validation de la vraie cible (DNS, HTTP, TLS)", lambda: t_validate_live(args, suite), live=True, threaded=True
        )

        suite.section(5)
        await suite.check(5, "fichiers présents, non vides, importables", lambda: t_files(5))
        for name in EXPECTED_PLUGINS:
            await suite.check(5, f"plugin {name} sur la cible", make_live_plugin_check(name, live_scan), live=True)

        suite.section(6)
        await suite.check(6, "fichiers présents, non vides, importables", lambda: t_files(6))
        await suite.check(6, "EventBus", t_event_bus)
        await suite.check(6, "pipeline : plantage, timeout, prérequis", t_pipeline_robustness)
        await suite.check(6, "pipeline : parallélisme d'un lot", t_pipeline_parallel)
        await suite.check(6, "engine : refuse une cible hors scope", lambda: t_engine_scope_guard(lab))
        await suite.check(6, "engine : scan complet sur le labo local", lambda: t_engine_lab(lab))
        await suite.check(6, "scan réel : résultat cohérent", lambda: t_live_result(live_scan), live=True)
        await suite.check(6, "scan réel : événements cohérents", lambda: t_live_events(live_scan), live=True)
        await suite.check(6, "scan réel : affichage du résultat", lambda: t_live_result_screen(live_scan), live=True)
    finally:
        server.shutdown()
        server.server_close()

    render_summary(suite.records)
    problems = [r for r in suite.records if r.status in ("FAIL", "ERROR")]
    if problems:
        out.print("[bold red]Échecs à corriger :[/]")
        for record in problems:
            out.print(f"  étape {record.step}  {escape(record.name)}\n    [dim]{escape(record.detail)}[/]")
        return 1
    out.print("[bold green]Tous les tests exécutés ont réussi.[/]")
    return 0


ARGS = parse_args()

if __name__ == "__main__":
    sys.exit(asyncio.run(main(ARGS)))
