"""Deterministic text, JSON, SARIF, and offline HTML renderers."""

from __future__ import annotations

import hashlib
import html
import json
from collections.abc import Callable
from typing import Any

from printfence.model import Finding, Report, Severity


def render_json(report: Report) -> str:
    """Render the canonical machine-readable report."""

    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def _location(finding: Finding) -> str:
    return f"line {finding.line}" if finding.line is not None else "file"


def render_text(report: Report) -> str:
    """Render a compact terminal report with actionable findings."""

    counts = report.counts_by_severity()
    highest = report.highest_severity.label if report.highest_severity is not None else "none"
    lines = [
        f"PrintFence {report.tool_version}",
        f"source: {report.source_name}",
        f"sha256: {report.sha256}",
        f"profile: {report.profile.name} ({report.profile.fingerprint})",
        (
            f"result: {highest} | critical {counts['critical']} | high {counts['high']} | "
            f"warning {counts['warning']} | note {counts['note']}"
        ),
        (
            f"scanned: {report.stats.lines} lines, {report.stats.commands} commands, "
            f"{report.stats.bytes} bytes"
        ),
    ]
    if not report.findings:
        lines.append("\nNo findings.")
    else:
        lines.append("\nFindings:")
        for finding in report.findings:
            lines.append(
                f"- [{finding.severity.label.upper()}] {finding.rule_id} "
                f"{_location(finding)}: {finding.title}"
            )
            lines.append(f"  {finding.message}")
            lines.append(f"  Fix: {finding.remediation}")
    lines.append("\nCoverage:")
    lines.extend(f"- {note}" for note in report.coverage_notes)
    return "\n".join(lines) + "\n"


def _sarif_level(severity: Severity) -> str:
    if severity >= Severity.HIGH:
        return "error"
    if severity == Severity.WARNING:
        return "warning"
    return "note"


def _fingerprint(report: Report, finding: Finding) -> str:
    material = "|".join(
        (
            report.sha256,
            finding.rule_id,
            str(finding.line or 0),
            finding.command or "",
            finding.evidence or "",
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def render_sarif(report: Report) -> str:
    """Render SARIF 2.1.0 for GitHub code scanning and other consumers."""

    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for finding in report.findings:
        rules.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "name": finding.title.replace(" ", ""),
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.message},
                "help": {
                    "text": finding.remediation,
                    "markdown": f"**Remediation:** {finding.remediation}",
                },
                "properties": {
                    "category": finding.category,
                    "precision": "high",
                    "problem.severity": finding.severity.label,
                },
            },
        )
        result: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": _sarif_level(finding.severity),
            "message": {
                "text": f"{finding.message} Remediation: {finding.remediation}",
            },
            "partialFingerprints": {
                "printfence/v1": _fingerprint(report, finding),
            },
            "properties": {
                "category": finding.category,
                "severity": finding.severity.label,
                "command": finding.command,
            },
        }
        if finding.line is not None:
            result["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": report.source_name},
                        "region": {"startLine": finding.line},
                    }
                }
            ]
        results.append(result)

    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PrintFence",
                        "informationUri": "https://github.com/KanadeK/printfence",
                        "semanticVersion": report.tool_version,
                        "rules": [rules[key] for key in sorted(rules)],
                    }
                },
                "artifacts": [
                    {
                        "location": {"uri": report.source_name},
                        "hashes": {"sha-256": report.sha256},
                    }
                ],
                "results": results,
                "properties": {
                    "profile": report.profile.name,
                    "profileFingerprint": report.profile.fingerprint,
                },
            }
        ],
    }
    return json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def _finding_rows(report: Report) -> str:
    if not report.findings:
        return '<tr><td colspan="6" class="empty">No findings for this machine profile.</td></tr>'
    rows: list[str] = []
    for finding in report.findings:
        evidence = html.escape(finding.evidence or "")
        rows.append(
            "<tr>"
            f'<td><span class="badge {finding.severity.label}">'
            f"{html.escape(finding.severity.label.upper())}</span></td>"
            f"<td><code>{html.escape(finding.rule_id)}</code></td>"
            f"<td>{finding.line if finding.line is not None else '—'}</td>"
            f"<td><strong>{html.escape(finding.title)}</strong>"
            f"<small>{html.escape(finding.message)}</small></td>"
            f"<td><code>{html.escape(finding.command or '—')}</code>"
            f"<small>{evidence}</small></td>"
            f"<td>{html.escape(finding.remediation)}</td>"
            "</tr>"
        )
    return "".join(rows)


def _command_rows(report: Report) -> str:
    if not report.command_counts:
        return '<p class="empty">No executable commands found.</p>'
    maximum = max(report.command_counts.values())
    rows: list[str] = []
    for command, count in sorted(
        report.command_counts.items(), key=lambda item: (-item[1], item[0])
    ):
        width = max(2.0, count / maximum * 100.0)
        rows.append(
            '<div class="command-row">'
            f"<code>{html.escape(command)}</code>"
            f'<div class="bar-track"><div class="bar" style="width:{width:.2f}%"></div></div>'
            f"<span>{count}</span>"
            "</div>"
        )
    return "".join(rows)


def _motion_rows(report: Report) -> str:
    rows: list[str] = []
    envelope = report.motion_envelope.to_dict()
    for axis in ("x", "y", "z"):
        observed = envelope[axis]
        configured = report.profile.axes[axis]
        observed_text = (
            "not observed"
            if observed["min"] is None
            else f"{observed['min']:g} … {observed['max']:g} mm"
        )
        rows.append(
            "<tr>"
            f"<th>{axis.upper()}</th>"
            f"<td>{html.escape(observed_text)}</td>"
            f"<td>{configured.minimum:g} … {configured.maximum:g} mm</td>"
            "</tr>"
        )
    return "".join(rows)


def render_html(report: Report) -> str:
    """Render a self-contained, escaped, no-network HTML report."""

    counts = report.counts_by_severity()
    highest = report.highest_severity.label if report.highest_severity is not None else "none"
    coverage = "".join(f"<li>{html.escape(note)}</li>" for note in report.coverage_notes)
    source = html.escape(report.source_name)
    profile_name = html.escape(report.profile.name)
    profile_hash = html.escape(report.profile.fingerprint or "unknown")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="PrintFence {html.escape(report.tool_version)}">
<title>PrintFence report — {source}</title>
<style>
:root {{
  color-scheme: dark;
  --bg:#0c1014;--panel:#141b21;--line:#29343e;--text:#edf2f5;--muted:#91a1ad;
  --critical:#ff5c70;--high:#ff9f43;--warning:#f7d154;--note:#66c7f4;--ok:#72d69c;
}}
*{{box-sizing:border-box}} body{{margin:0;background:var(--bg);color:var(--text);
font:14px/1.55 ui-monospace,SFMono-Regular,Consolas,monospace}}
main{{max-width:1180px;margin:0 auto;padding:40px 22px 70px}}
header{{display:grid;grid-template-columns:1fr auto;gap:24px;align-items:end;margin-bottom:28px}}
h1{{font:700 clamp(32px,6vw,64px)/.95 system-ui,sans-serif;margin:0;letter-spacing:-.05em}}
.eyebrow{{color:var(--ok);text-transform:uppercase;letter-spacing:.16em;font-weight:700}}
.hash{{color:var(--muted);word-break:break-all}} .verdict{{text-align:right}}
.verdict strong{{display:block;font:800 24px system-ui,sans-serif;text-transform:uppercase}}
.grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:22px 0}}
.card,.panel{{background:var(--panel);border:1px solid var(--line);border-radius:12px}}
.card{{padding:18px}} .card strong{{display:block;font:800 30px system-ui,sans-serif}}
.card span,small{{color:var(--muted)}} .panel{{padding:22px;margin-top:14px;overflow:auto}}
h2{{font:750 19px system-ui,sans-serif;margin:0 0 16px}}
table{{width:100%;border-collapse:collapse;min-width:800px}} th,td{{padding:12px 10px;
border-bottom:1px solid var(--line);text-align:left;vertical-align:top}}
td small{{display:block;margin-top:5px;max-width:48ch;word-break:break-word}}
.badge{{display:inline-block;padding:3px 8px;border-radius:99px;font-weight:800;font-size:11px}}
.critical{{color:var(--critical)}} .high{{color:var(--high)}} .warning{{color:var(--warning)}}
.note{{color:var(--note)}} .badge.critical{{background:#3a1920}} .badge.high{{background:#382719}}
.badge.warning{{background:#36311b}} .badge.note{{background:#17303b}}
.command-row{{display:grid;grid-template-columns:70px 1fr 52px;gap:12px;
align-items:center;margin:8px 0}}
.bar-track{{height:8px;background:#202a32;border-radius:99px;overflow:hidden}}
.bar{{height:100%;background:linear-gradient(90deg,var(--ok),var(--note));border-radius:99px}}
.two{{display:grid;grid-template-columns:1fr 1fr;gap:14px}}
.empty{{color:var(--muted);padding:24px}}
footer{{color:var(--muted);margin-top:24px}} code{{color:#c9e7f5}}
@media(max-width:820px){{header,.two{{grid-template-columns:1fr}}
.grid{{grid-template-columns:1fr 1fr}}
.verdict{{text-align:left}}}} @media(max-width:520px){{.grid{{grid-template-columns:1fr}}}}
</style>
</head>
<body data-source-sha256="{html.escape(report.sha256)}">
<main>
<header>
  <div><div class="eyebrow">Offline G-code security report</div><h1>PrintFence</h1></div>
  <div class="verdict"><span>Highest severity</span>
  <strong class="{highest}">{highest}</strong></div>
</header>
<p><strong>{source}</strong> · profile {profile_name}</p>
<p class="hash">SHA-256 {html.escape(report.sha256)}<br>Profile {profile_hash}</p>
<section class="grid">
  <div class="card critical"><strong>{counts["critical"]}</strong><span>critical</span></div>
  <div class="card high"><strong>{counts["high"]}</strong><span>high</span></div>
  <div class="card warning"><strong>{counts["warning"]}</strong><span>warnings</span></div>
  <div class="card note"><strong>{report.stats.commands}</strong><span>commands scanned</span></div>
</section>
<section class="panel"><h2>Findings</h2><table>
<thead><tr><th>Severity</th><th>Rule</th><th>Line</th><th>Finding</th><th>Evidence</th><th>Repair</th></tr></thead>
<tbody>{_finding_rows(report)}</tbody></table></section>
<div class="two">
  <section class="panel"><h2>Command distribution</h2>{_command_rows(report)}</section>
  <section class="panel"><h2>Motion envelope</h2><table>
  <thead><tr><th>Axis</th><th>Observed</th><th>Profile</th></tr></thead>
  <tbody>{_motion_rows(report)}</tbody></table></section>
</div>
<section class="panel"><h2>Coverage boundary</h2><ul>{coverage}</ul></section>
<footer>Generated locally by PrintFence {html.escape(report.tool_version)}.
No network resources.</footer>
</main>
</body>
</html>
"""


RENDERERS: dict[str, Callable[[Report], str]] = {
    "text": render_text,
    "json": render_json,
    "sarif": render_sarif,
    "html": render_html,
}


def render_report(report: Report, format_name: str) -> str:
    """Render using a named supported format."""

    try:
        renderer = RENDERERS[format_name]
    except KeyError as exc:
        raise ValueError(f"unsupported report format: {format_name}") from exc
    return renderer(report)
