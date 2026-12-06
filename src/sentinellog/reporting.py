import json
from collections import Counter, defaultdict
from dataclasses import asdict
from html import escape

from jinja2 import Environment, PackageLoader, select_autoescape

from sentinellog.models import Check, Event, Finding

_SEVERITIES = ("critical", "high", "medium", "low")
_AUDIT_STATUSES = ("pass", "fail", "skip")


def _cell(text: str) -> str:
    text = " ".join(text.splitlines())
    return "".join(f"\\{char}" if char in "\\`*_{}[]|!" else escape(char) for char in text)


def _navigator_layer(findings: list[Finding]) -> str:
    grouped: dict[str, Counter[str]] = defaultdict(Counter)
    for finding in findings:
        grouped[finding.technique.id][finding.title] += 1
    techniques = [
        {
            "techniqueID": technique_id,
            "score": sum(titles.values()),
            "comment": "; ".join(f"{title}: {count}" for title, count in sorted(titles.items())),
            "metadata": [{"name": "Findings", "value": str(sum(titles.values()))}],
        }
        for technique_id, titles in sorted(grouped.items())
    ]
    return json.dumps({
        "name": "SentinelLog findings",
        "versions": {"navigator": "5.3.2", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (
            "Scores count findings, not severity. Audit findings map weaknesses to techniques "
            "they can facilitate; they do not indicate attacks were observed."
        ),
        "layout": {"showID": True, "expandedSubtechniques": "annotated"},
        "sorting": 3,
        "techniques": techniques,
        "gradient": {
            "colors": ["#ffe6a7", "#db6254"],
            "minValue": 0,
            "maxValue": max((entry["score"] for entry in techniques), default=1),
        },
        "metadata": [{"name": "Total findings", "value": str(len(findings))}],
    }, indent=2)


def render(
    format: str, events: list[Event], findings: list[Finding], checks: list[Check], ignored: int,
    *, source_label: str | None = None, navigator_preview: bool = False,
) -> str:
    if format == "navigator":
        return _navigator_layer(findings)
    if format == "json":
        return json.dumps(
            {"events": [asdict(event) for event in events], "ignored_lines": ignored,
             "findings": [asdict(finding) for finding in findings],
             "checks": [asdict(check) for check in checks]},
            default=lambda stamp: stamp.isoformat(), indent=2,
        )
    if format == "md":
        lines = [
            "# SentinelLog report", "",
            f"{len(events)} events · {len(findings)} findings · {ignored} ignored lines", "",
            "## Findings", "",
            "| Severity | Finding | MITRE ATT&CK | Detail |", "| --- | --- | --- | --- |",
        ]
        for result in findings:
            technique = f"{result.technique.id} — {result.technique.name}"
            cells = (result.severity, result.title, technique, result.detail)
            lines.append("| " + " | ".join(map(_cell, cells)) + " |")
        if checks:
            lines.extend(["", "## Hardening checks", "",
                          "| Check | Status | Severity | MITRE ATT&CK | Detail |",
                          "| --- | --- | --- | --- | --- |"])
            for check in checks:
                technique = f"{check.technique.id} — {check.technique.name}"
                cells = (check.id, check.status, check.severity, technique, check.detail)
                lines.append("| " + " | ".join(map(_cell, cells)) + " |")
        return "\n".join(lines)
    severity = Counter(finding.severity for finding in findings)
    by_hour = Counter(event.timestamp.strftime("%Y-%m-%d %H:00") for event in events)
    top_ip = Counter(event.src_ip for event in events if event.src_ip).most_common(8)
    charts = {
        "severity": [(level.title(), severity[level]) for level in _SEVERITIES],
        "timeline": sorted(by_hour.items()),
        "addresses": top_ip,
    }
    audit_status = Counter(check.status for check in checks)
    if checks:
        charts["audit-status"] = [(status.title(), audit_status[status]) for status in _AUDIT_STATUSES]
    env = Environment(loader=PackageLoader("sentinellog"), autoescape=select_autoescape())
    return env.get_template("report.html").render(
        findings=findings, checks=checks, severity=severity, severities=_SEVERITIES,
        event_count=len(events), ignored=ignored, source_label=source_label,
        audit_status=audit_status, charts=charts, navigator_preview=navigator_preview,
    )
