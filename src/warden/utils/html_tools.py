import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from warden.utils.url_tools import ALLOWED_SCHEMES, normalize_url

IGNORED_PREFIXES = ("#", "javascript:", "mailto:", "tel:", "data:", "sms:", "about:", "blob:")
SKIPPED_INPUT_TYPES = frozenset({"submit", "button", "image", "reset"})
CHECKABLE_TYPES = frozenset({"checkbox", "radio"})
META_REFRESH_RE = re.compile(r"url\s*=\s*['\"]?([^'\";]+)", re.IGNORECASE)
MAX_INLINE_SCRIPT = 200_000

STATIC_EXTENSIONS = frozenset(
    {
        "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "avif",
        "css", "js", "mjs", "map",
        "woff", "woff2", "ttf", "eot", "otf",
        "mp3", "mp4", "avi", "mov", "webm", "wav", "ogg",
        "zip", "gz", "tar", "rar", "7z",
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
        "exe", "dmg", "iso", "apk",
    }
)


@dataclass
class FormField:
    name: str
    type: str = "text"
    value: str = ""


@dataclass
class Form:
    action: str
    method: str = "GET"
    enctype: str = ""
    fields: list[FormField] = field(default_factory=list)


@dataclass
class ParsedHtml:
    links: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    inline_scripts: list[str] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)


@dataclass
class PageRecord:
    url: str
    status_code: int
    content_type: str
    parsed: ParsedHtml


def is_static(url: str) -> bool:
    name = urlsplit(url).path.rsplit("/", 1)[-1]
    if "." not in name:
        return False
    return name.rsplit(".", 1)[-1].lower() in STATIC_EXTENSIONS


def resolve_reference(base: str, reference: str) -> str | None:
    reference = (reference or "").strip()
    if not reference or reference.lower().startswith(IGNORED_PREFIXES):
        return None
    try:
        absolute = urljoin(base, reference)
        if urlsplit(absolute).scheme.lower() not in ALLOWED_SCHEMES:
            return None
        return normalize_url(absolute)
    except ValueError:
        return None


class _Collector(HTMLParser):
    def __init__(self, page_url: str):
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.base = page_url
        self.result = ParsedHtml()
        self._form: Form | None = None
        self._select: FormField | None = None
        self._select_filled = False
        self._script: list[str] | None = None

    def _add_link(self, reference: str) -> None:
        resolved = resolve_reference(self.base, reference)
        if resolved:
            self.result.links.append(resolved)

    def _add_field(self, name: str, kind: str, value: str) -> FormField | None:
        if self._form is None or not name:
            return None
        if any(existing.name == name for existing in self._form.fields):
            return None
        created = FormField(name=name, type=kind, value=value)
        self._form.fields.append(created)
        return created

    def _close_form(self) -> None:
        if self._form is not None:
            self.result.forms.append(self._form)
        self._form = None
        self._select = None

    def _open_form(self, values: dict[str, str]) -> None:
        self._close_form()
        action = values.get("action", "").strip()
        if action:
            target = resolve_reference(self.base, action)
            if target is None:
                return
        else:
            target = self.page_url
        method = values.get("method", "get").strip().upper()
        if method not in ("GET", "POST"):
            method = "GET"
        self._form = Form(
            action=target, method=method, enctype=values.get("enctype", "").strip().lower()
        )

    def _flush_script(self) -> None:
        if self._script is not None:
            text = "".join(self._script).strip()
            if text:
                self.result.inline_scripts.append(text[:MAX_INLINE_SCRIPT])
        self._script = None

    def handle_starttag(self, tag, attrs):
        values = {name: (value or "") for name, value in attrs}
        if tag == "base":
            resolved = resolve_reference(self.base, values.get("href", ""))
            if resolved:
                self.base = resolved
        elif tag in ("a", "area"):
            self._add_link(values.get("href", ""))
        elif tag in ("iframe", "frame"):
            self._add_link(values.get("src", ""))
        elif tag == "meta":
            if values.get("http-equiv", "").strip().lower() == "refresh":
                match = META_REFRESH_RE.search(values.get("content", ""))
                if match:
                    self._add_link(match.group(1).strip())
        elif tag == "script":
            source = values.get("src", "").strip()
            if source:
                resolved = resolve_reference(self.base, source)
                if resolved:
                    self.result.scripts.append(resolved)
            else:
                self._script = []
        elif tag == "form":
            self._open_form(values)
        elif tag == "input":
            kind = values.get("type", "text").strip().lower() or "text"
            if kind in SKIPPED_INPUT_TYPES:
                return
            value = values.get("value", "")
            if kind in CHECKABLE_TYPES and not value:
                value = "on"
            self._add_field(values.get("name", ""), kind, value)
        elif tag == "textarea":
            self._add_field(values.get("name", ""), "textarea", "")
        elif tag == "select":
            self._select = self._add_field(values.get("name", ""), "select", "")
            self._select_filled = False
        elif tag == "option":
            if self._select is not None and not self._select_filled:
                self._select.value = values.get("value", "")
                self._select_filled = True

    def handle_endtag(self, tag):
        if tag == "script":
            self._flush_script()
        elif tag == "form":
            self._close_form()
        elif tag == "select":
            self._select = None

    def handle_data(self, data):
        if self._script is not None:
            self._script.append(data)

    def finish(self) -> None:
        self._flush_script()
        self._close_form()


def parse_html(html_text: str, page_url: str) -> ParsedHtml:
    collector = _Collector(page_url)
    try:
        collector.feed(html_text)
        collector.close()
    except (AssertionError, ValueError, RecursionError):
        pass
    collector.finish()
    result = collector.result
    result.links = list(dict.fromkeys(result.links))
    result.scripts = list(dict.fromkeys(result.scripts))
    return result
