import json
import re
import unicodedata

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SCORES = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
PRECISION = {"confirmed": "high", "probable": "medium", "tentative": "low"}
PRECISION_RANK = {"low": 0, "medium": 1, "high": 2}


def _slug(text: str) -> str:
    ascii_text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    return re.sub(r"[^a-z0-9]+", "-", ascii_text.lower()).strip("-") or "finding"


def _utc(value: str) -> str:
    return value.replace("+00:00", "Z")


def _rule(rule_id: str, finding: dict) -> dict:
    tags = ["security"]
    if finding.get("cwe"):
        tags.append(f"external/cwe/{finding['cwe'].lower()}")
    if finding.get("owasp"):
        tags.append(finding["owasp"])
    rule = {
        "id": rule_id,
        "name": _slug(finding["title"]),
        "shortDescription": {"text": finding["title"]},
        "fullDescription": {"text": finding["description"] or finding["title"]},
        "help": {"text": finding["remediation"] or finding["description"] or finding["title"]},
        "defaultConfiguration": {"level": LEVELS[finding["severity"]]},
        "properties": {
            "tags": tags,
            "security-severity": SCORES[finding["severity"]],
            "precision": PRECISION[finding["confidence"]],
        },
    }
    if finding["references"]:
        rule["helpUri"] = finding["references"][0]
    return rule


def _merge_rule(rule: dict, finding: dict) -> None:
    properties = rule["properties"]
    if float(SCORES[finding["severity"]]) > float(properties["security-severity"]):
        properties["security-severity"] = SCORES[finding["severity"]]
        rule["defaultConfiguration"]["level"] = LEVELS[finding["severity"]]
    candidate = PRECISION[finding["confidence"]]
    if PRECISION_RANK[candidate] > PRECISION_RANK[properties["precision"]]:
        properties["precision"] = candidate


def _result(rule_id: str, index: int, finding: dict) -> dict:
    properties = {
        "severity": finding["severity"],
        "confidence": finding["confidence"],
        "plugin": finding["plugin"],
        "parameter": finding["parameter"],
        "cwe": finding["cwe"],
        "owasp": finding["owasp"],
    }
    text = finding["title"]
    if finding["description"]:
        text = f"{finding['title']}. {finding['description']}"
    result = {
        "ruleId": rule_id,
        "ruleIndex": index,
        "level": LEVELS[finding["severity"]],
        "message": {"text": text},
        "partialFingerprints": {"wardenFingerprint/v1": finding["id"]},
        "properties": {key: value for key, value in properties.items() if value},
    }
    if finding["url"]:
        result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": finding["url"]}}}]
    return result


def render_sarif(report: dict) -> str:
    rules: list[dict] = []
    index_by_id: dict[str, int] = {}
    results: list[dict] = []

    for finding in report["findings"]:
        rule_id = f"{finding['plugin']}/{_slug(finding['title'])}"
        if rule_id not in index_by_id:
            index_by_id[rule_id] = len(rules)
            rules.append(_rule(rule_id, finding))
        else:
            _merge_rule(rules[index_by_id[rule_id]], finding)
        results.append(_result(rule_id, index_by_id[rule_id], finding))

    scan = report["scan"]
    failed = report["coverage"]["failed"]
    document = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report["tool"]["name"],
                        "version": report["tool"]["version"],
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": not failed,
                        "startTimeUtc": _utc(scan["started_at"]),
                        "endTimeUtc": _utc(scan["finished_at"]),
                        "toolExecutionNotifications": [
                            {
                                "level": "error",
                                "message": {"text": f"{item['name']} : {item['error']}"},
                            }
                            for item in failed
                        ],
                    }
                ],
                "properties": {"target": scan["target"]},
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"
