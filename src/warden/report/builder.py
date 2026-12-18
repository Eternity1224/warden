import re
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from warden import __version__
from warden.core.models import Finding
from warden.core.result import ScanResult
from warden.core.scheduler import STATUS_FAILED, STATUS_OK, STATUS_SKIPPED, STATUS_TIMEOUT

SCHEMA_VERSION = "1.0"
MAX_TEXT = 4000
MAX_SAMPLE = 80

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
CONFIDENCE_ORDER = ("confirmed", "probable", "tentative")
SEVERITY_LABELS = {
    "critical": "Critique",
    "high": "Élevée",
    "medium": "Moyenne",
    "low": "Faible",
    "info": "Info",
}
CONFIDENCE_LABELS = {
    "confirmed": "Confirmée",
    "probable": "Probable",
    "tentative": "À vérifier",
}
LIMITATIONS = (
    "Analyse automatisée : elle ne remplace pas un audit manuel (logique métier, contrôle d'accès, chaînes d'attaque).",
    "Les findings de confiance « À vérifier » sont des indices à confirmer manuellement.",
    "Seuls les plugins listés dans la couverture ont été exécutés ; l'absence de finding ne prouve pas l'absence de faille.",
    "Les valeurs sensibles (cookies, jetons, secrets) sont masquées ou non conservées dans ce rapport.",
)

_SENSITIVE_LINE = re.compile(
    r"^([ \t]*(?:set-cookie|cookie|authorization|proxy-authorization|x-api-key)[ \t]*:[ \t]*)(.*)$",
    re.IGNORECASE | re.MULTILINE,
)


def _mask_match(match: re.Match) -> str:
    prefix, value = match.group(1), match.group(2)
    if prefix.strip().lower().startswith("set-cookie"):
        head, separator, tail = value.partition(";")
        name, equals, _ = head.partition("=")
        return f"{prefix}{name}{equals}****{separator}{tail}"
    return f"{prefix}****"


def redact_text(text: str) -> str:
    return _SENSITIVE_LINE.sub(_mask_match, text or "")


def _clip(text: str, limit: int = MAX_TEXT) -> str:
    cleaned = redact_text(text)
    if len(cleaned) > limit:
        return cleaned[:limit] + "\n… [tronqué]"
    return cleaned


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds")


def _safe_config(config: dict) -> dict:
    data = dict(config)
    proxy = data.get("proxy")
    if proxy:
        parts = urlsplit(proxy)
        if parts.username or parts.password:
            host = parts.hostname or ""
            if parts.port:
                host = f"{host}:{parts.port}"
            data["proxy"] = urlunsplit((parts.scheme, host, parts.path, parts.query, ""))
    return data


def _finding_dict(finding: Finding) -> dict:
    endpoint = finding.endpoint
    return {
        "id": finding.fingerprint,
        "plugin": finding.plugin,
        "title": finding.title,
        "severity": str(finding.severity),
        "confidence": str(finding.confidence),
        "url": endpoint.url if endpoint else None,
        "method": endpoint.method if endpoint else None,
        "parameter": finding.parameter,
        "description": finding.description,
        "evidence": _clip(finding.evidence),
        "request": _clip(finding.request),
        "response": _clip(finding.response),
        "remediation": finding.remediation,
        "references": list(finding.references),
        "cwe": finding.cwe,
        "owasp": finding.owasp,
        "found_at": _iso(finding.created_at),
    }


def _endpoint_dict(endpoint) -> dict:
    return {
        "url": endpoint.url,
        "method": endpoint.method,
        "status_code": endpoint.status_code,
        "content_type": endpoint.content_type,
        "source": endpoint.source,
        "params": [
            {
                "name": param.name,
                "location": param.location.value,
                "sample": param.sample_value[:MAX_SAMPLE],
            }
            for param in endpoint.params
        ],
    }


def build_report(result: ScanResult) -> dict:
    ordered = sorted(
        result.findings, key=lambda f: (f.severity.rank, f.confidence.rank), reverse=True
    )
    findings = [_finding_dict(finding) for finding in ordered]

    by_severity = {name: 0 for name in SEVERITY_ORDER}
    by_confidence = {name: 0 for name in CONFIDENCE_ORDER}
    for item in findings:
        by_severity[item["severity"]] += 1
        by_confidence[item["confidence"]] += 1

    executed = [o for o in result.outcomes if o.status == STATUS_OK]
    skipped = [o for o in result.outcomes if o.status == STATUS_SKIPPED]
    failed = [o for o in result.outcomes if o.status in (STATUS_FAILED, STATUS_TIMEOUT)]

    technologies = [
        {"name": name, "version": version}
        for name, version in sorted(result.technologies.items(), key=lambda item: item[0].lower())
    ]
    endpoints = [
        _endpoint_dict(endpoint)
        for endpoint in sorted(result.endpoints, key=lambda e: (e.url, e.method))
    ]
    issues = [f"{outcome.name} : {outcome.detail}" for outcome in failed]

    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "WARDEN", "version": __version__},
        "generated_at": _iso(datetime.now(timezone.utc)),
        "scan": {
            "target": result.target,
            "mode": result.config.get("mode"),
            "started_at": _iso(result.started_at),
            "finished_at": _iso(result.finished_at),
            "duration_seconds": round(result.duration, 2),
            "requests": result.request_count,
            "blocked_requests": result.blocked_count,
            "config": _safe_config(result.config),
        },
        "summary": {
            "total_findings": len(findings),
            "by_severity": by_severity,
            "by_confidence": by_confidence,
            "plugins": {
                "executed": len(executed),
                "skipped": len(skipped),
                "failed": len(failed),
            },
            "endpoints": len(endpoints),
            "technologies": len(technologies),
            "subdomains": len(result.subdomains),
            "coverage_complete": not failed,
        },
        "attack_surface": {
            "technologies": technologies,
            "subdomains": sorted(result.subdomains),
            "endpoints": endpoints,
        },
        "findings": findings,
        "coverage": {
            "executed": [
                {
                    "name": o.name,
                    "phase": o.phase,
                    "duration_seconds": round(o.duration, 2),
                    "findings": len(o.findings),
                }
                for o in executed
            ],
            "skipped": [{"name": o.name, "phase": o.phase, "reason": o.detail} for o in skipped],
            "failed": [
                {"name": o.name, "phase": o.phase, "status": o.status, "error": o.detail}
                for o in failed
            ],
            "issues": issues,
        },
        "limitations": list(LIMITATIONS),
    }
