import re
from urllib.parse import urlsplit

from warden.core.context import Context
from warden.core.models import Confidence, Endpoint, Finding, Param, ParamLocation, Severity
from warden.core.plugins.base import Plugin
from warden.utils.html_tools import Form, FormField, PageRecord

TOKEN_RE = re.compile(r"csrf|xsrf|token|nonce|authenticity|antiforgery|anti-forgery", re.IGNORECASE)
MAX_SAMPLE = 80
OWASP_ACCESS = "A01:2021 Broken Access Control"
OWASP_CRYPTO = "A02:2021 Cryptographic Failures"
OWASP_DESIGN = "A04:2021 Insecure Design"
OWASP_AUTH = "A07:2021 Identification and Authentication Failures"


def sample_value(form_field: FormField) -> str:
    if form_field.type == "password" or TOKEN_RE.search(form_field.name):
        return ""
    return form_field.value[:MAX_SAMPLE]


def build_endpoint(form: Form) -> Endpoint:
    location = ParamLocation.QUERY if form.method == "GET" else ParamLocation.BODY
    endpoint = Endpoint(url=form.action, method=form.method, source="form")
    for form_field in form.fields:
        endpoint.add_param(
            Param(name=form_field.name, location=location, sample_value=sample_value(form_field))
        )
    return endpoint


class FormsParams(Plugin):
    name = "forms_params"
    phase = "crawl"
    description = "Extrait les formulaires et paramètres, signale les formulaires à risque"
    requires = ("pages",)
    after = ("crawler",)

    async def run(self, ctx: Context) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple] = set()
        for page in ctx.data["pages"].values():
            for form in page.parsed.forms:
                signature = (form.method, form.action, tuple(f.name for f in form.fields))
                if signature in seen:
                    continue
                seen.add(signature)
                endpoint = build_endpoint(form)
                if ctx.scope.is_allowed(form.action):
                    ctx.add_endpoint(endpoint)
                findings.extend(self._analyze(page, form, endpoint))
        return findings

    def _analyze(self, page: PageRecord, form: Form, endpoint: Endpoint) -> list[Finding]:
        findings: list[Finding] = []
        passwords = [f for f in form.fields if f.type == "password"]
        uploads = [f for f in form.fields if f.type == "file"]
        visible = [f for f in form.fields if f.type != "hidden"]
        has_token = any(TOKEN_RE.search(f.name) for f in form.fields)

        listing = ", ".join(f"{f.name} ({f.type})" for f in form.fields) or "aucun champ"
        evidence = f"Page : {page.url}\nFormulaire : {form.method} {form.action}\nChamps : {listing}"
        request = f"{form.method} {form.action}"

        def add(title, severity, confidence, description, remediation, cwe, owasp, parameter=None):
            findings.append(
                self.finding(
                    title,
                    severity=severity,
                    confidence=confidence,
                    endpoint=endpoint,
                    parameter=parameter,
                    description=description,
                    evidence=evidence,
                    request=request,
                    remediation=remediation,
                    cwe=cwe,
                    owasp=owasp,
                )
            )

        if passwords and urlsplit(form.action).scheme == "http":
            add(
                "Mot de passe envoyé en clair (formulaire HTTP)",
                Severity.HIGH,
                Confidence.CONFIRMED,
                "Le formulaire envoie un champ mot de passe vers une adresse HTTP non chiffrée : "
                "les identifiants peuvent être interceptés sur le réseau.",
                "Servir la page et l'action du formulaire en HTTPS, avec redirection "
                "automatique et en-tête HSTS.",
                "CWE-319",
                OWASP_CRYPTO,
                passwords[0].name,
            )

        if passwords and form.method == "GET":
            add(
                "Mot de passe transmis par la méthode GET",
                Severity.MEDIUM,
                Confidence.CONFIRMED,
                "Avec GET, le mot de passe apparaît dans l'URL : historique du navigateur, "
                "journaux du serveur et en-tête Referer.",
                "Utiliser la méthode POST pour tout formulaire contenant des identifiants.",
                "CWE-598",
                OWASP_AUTH,
                passwords[0].name,
            )

        if passwords and urlsplit(form.action).hostname != urlsplit(page.url).hostname:
            add(
                "Identifiants envoyés vers un autre domaine",
                Severity.MEDIUM,
                Confidence.TENTATIVE,
                "Le formulaire de connexion envoie les identifiants à un domaine différent de "
                "celui de la page. C'est parfois voulu (authentification unique), à vérifier.",
                "Vérifier que le domaine de destination est de confiance et documenté.",
                "CWE-522",
                OWASP_AUTH,
                passwords[0].name,
            )

        if form.method == "POST" and visible and not has_token:
            add(
                "Formulaire POST sans jeton anti-CSRF apparent",
                Severity.LOW,
                Confidence.TENTATIVE,
                "Aucun champ ressemblant à un jeton anti-CSRF n'a été trouvé. La protection peut "
                "exister autrement (en-tête, cookie SameSite) : à vérifier manuellement.",
                "Ajouter un jeton anti-CSRF imprévisible, lié à la session, vérifié côté serveur.",
                "CWE-352",
                OWASP_ACCESS,
            )

        if uploads:
            add(
                "Point d'envoi de fichiers",
                Severity.INFO,
                Confidence.CONFIRMED,
                "Le formulaire permet d'envoyer un fichier. À tester manuellement : types "
                "acceptés, taille, emplacement de stockage, exécution possible.",
                "Valider le type et la taille côté serveur, renommer les fichiers, les stocker "
                "hors de la racine web et ne jamais les exécuter.",
                "CWE-434",
                OWASP_DESIGN,
                uploads[0].name,
            )
        return findings
