"""Report generation module for logan (Text, JSON, and HTML)."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from html import escape
import json
from typing import Sequence

from logan.rules import Alert, RULE_METADATA, parse_timestamp

SEVERITY_ORDER: dict[str, int] = {"High": 0, "Medium": 1, "Low": 2}


def _rule_info(rule_id: str) -> tuple[str, str]:
    """Return (rule_name, mitre_tag) for a rule_id."""
    return RULE_METADATA.get(rule_id, (rule_id, "T1110"))


def _sort_alerts_by_severity(alerts: Sequence[Alert]) -> list[Alert]:
    """Return alerts sorted High -> Medium -> Low, then chronologically."""
    return sorted(
        alerts,
        key=lambda a: (SEVERITY_ORDER.get(a.severity, 99), parse_timestamp(a.first_seen)),
    )


def format_text_report(
    alerts: Sequence[Alert],
    parsed_count: int,
    unparsed_count: int,
) -> str:
    """Format alerts as a human-readable plain-text terminal summary."""
    lines = [
        f"Parsed events: {parsed_count} | Unparsed lines: {unparsed_count} | Alerts: {len(alerts)}"
    ]
    for alert in _sort_alerts_by_severity(alerts):
        name, mitre = _rule_info(alert.rule_id)
        lines.append(
            f"[{alert.severity}] {alert.rule_id} - {name} [{mitre}] | {alert.src_ip} | "
            f"{alert.first_seen} -> {alert.last_seen} ({len(alert.evidence)} event(s))"
        )
    return "\n".join(lines)


def generate_json_report(
    alerts: Sequence[Alert],
    parsed_count: int,
    unparsed_count: int,
    source: str = "",
) -> str:
    """Serialize summary statistics and all alerts to a formatted JSON string."""
    severity_counts = {"High": 0, "Medium": 0, "Low": 0}
    for alert in alerts:
        if alert.severity in severity_counts:
            severity_counts[alert.severity] += 1

    serialized_alerts = []
    for alert in _sort_alerts_by_severity(alerts):
        name, mitre = _rule_info(alert.rule_id)
        serialized_alerts.append(
            {
                "rule_id": alert.rule_id,
                "rule_name": name,
                "mitre_attack": mitre,
                "severity": alert.severity,
                "src_ip": alert.src_ip,
                "first_seen": alert.first_seen,
                "last_seen": alert.last_seen,
                "evidence_count": len(alert.evidence),
                "evidence": list(alert.evidence),
            }
        )

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "summary": {
            "parsed_events": parsed_count,
            "unparsed_lines": unparsed_count,
            "total_alerts": len(alerts),
            "severity_counts": severity_counts,
            "unique_source_ips": len({a.src_ip for a in alerts}),
        },
        "alerts": serialized_alerts,
    }
    return json.dumps(payload, indent=2)


def generate_html_report(
    alerts: Sequence[Alert],
    parsed_count: int,
    unparsed_count: int,
    source: str = "",
) -> str:
    """Generate a standalone HTML security report with summary, severity view, and per-IP timeline."""
    sorted_alerts = _sort_alerts_by_severity(alerts)
    severity_counts = {"High": 0, "Medium": 0, "Low": 0}
    for alert in sorted_alerts:
        if alert.severity in severity_counts:
            severity_counts[alert.severity] += 1

    unique_ips = len({a.src_ip for a in sorted_alerts})
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Build Alerts by Severity sections
    severity_sections: list[str] = []
    for level in ("High", "Medium", "Low"):
        group = [a for a in sorted_alerts if a.severity == level]
        if not group:
            continue
        cards: list[str] = []
        for alert in group:
            name, mitre = _rule_info(alert.rule_id)
            evidence_html = "\n".join(f"<li><code>{escape(line)}</code></li>" for line in alert.evidence)
            cards.append(
                f"""
                <div class="alert-card sev-{escape(level.lower())}">
                  <div class="alert-header">
                    <span class="badge sev-badge-{escape(level.lower())}">{escape(level)}</span>
                    <strong>{escape(alert.rule_id)} &mdash; {escape(name)}</strong>
                    <span class="tag">{escape(mitre)}</span>
                    <span class="ip">Source IP: <code>{escape(alert.src_ip)}</code></span>
                  </div>
                  <div class="alert-meta">
                    Window: {escape(alert.first_seen)} &rarr; {escape(alert.last_seen)}
                    ({len(alert.evidence)} event(s))
                  </div>
                  <details>
                    <summary>View evidence ({len(alert.evidence)} line(s))</summary>
                    <ul class="evidence-list">{evidence_html}</ul>
                  </details>
                </div>
                """
            )
        severity_sections.append(
            f'<section><h3>{escape(level)} Severity ({len(group)})</h3>{"".join(cards)}</section>'
        )

    if not severity_sections:
        severity_html = '<p class="empty">No alerts detected.</p>'
    else:
        severity_html = "".join(severity_sections)

    # Build Per-IP Timeline
    by_ip: defaultdict[str, list[Alert]] = defaultdict(list)
    for alert in alerts:
        by_ip[alert.src_ip].append(alert)

    timeline_blocks: list[str] = []
    for ip in sorted(by_ip.keys()):
        ip_alerts = sorted(by_ip[ip], key=lambda a: parse_timestamp(a.first_seen))
        rows: list[str] = []
        for alert in ip_alerts:
            name, mitre = _rule_info(alert.rule_id)
            rows.append(
                f"""
                <tr>
                  <td>{escape(alert.first_seen)}</td>
                  <td>{escape(alert.last_seen)}</td>
                  <td><span class="badge sev-badge-{escape(alert.severity.lower())}">{escape(alert.severity)}</span></td>
                  <td>{escape(alert.rule_id)} &mdash; {escape(name)}</td>
                  <td><code>{escape(mitre)}</code></td>
                  <td>{len(alert.evidence)}</td>
                </tr>
                """
            )
        timeline_blocks.append(
            f"""
            <div class="ip-block">
              <h4>Source IP: <code>{escape(ip)}</code> ({len(ip_alerts)} alert(s))</h4>
              <table>
                <thead>
                  <tr>
                    <th>First Seen</th>
                    <th>Last Seen</th>
                    <th>Severity</th>
                    <th>Rule</th>
                    <th>ATT&amp;CK</th>
                    <th>Events</th>
                  </tr>
                </thead>
                <tbody>{"".join(rows)}</tbody>
              </table>
            </div>
            """
        )

    timeline_html = "".join(timeline_blocks) if timeline_blocks else '<p class="empty">No suspicious IPs observed.</p>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>logan Security Log Report</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 2rem auto; max-width: 980px; color: #1f2937; line-height: 1.5; padding: 0 1rem; }}
    h1, h2, h3, h4 {{ color: #111827; }}
    .meta {{ color: #4b5563; font-size: 0.9rem; margin-bottom: 1.5rem; }}
    .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 0.75rem; margin: 1rem 0 2rem; }}
    .stat {{ border: 1px solid #e5e7eb; border-radius: 6px; padding: 0.75rem 1rem; background: #f9fafb; }}
    .stat-label {{ font-size: 0.8rem; color: #6b7280; text-transform: uppercase; }}
    .stat-value {{ font-size: 1.5rem; font-weight: 700; }}
    .alert-card {{ border: 1px solid #e5e7eb; border-left: 4px solid #6b7280; border-radius: 6px; padding: 0.85rem 1rem; margin-bottom: 0.75rem; background: #fff; }}
    .sev-high {{ border-left-color: #dc2626; }}
    .sev-medium {{ border-left-color: #d97706; }}
    .sev-low {{ border-left-color: #2563eb; }}
    .alert-header {{ display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; }}
    .alert-meta {{ font-size: 0.88rem; color: #4b5563; margin: 0.35rem 0; }}
    .badge {{ display: inline-block; padding: 0.1rem 0.45rem; border-radius: 4px; font-size: 0.78rem; font-weight: 600; color: #fff; }}
    .sev-badge-high {{ background: #dc2626; }}
    .sev-badge-medium {{ background: #d97706; }}
    .sev-badge-low {{ background: #2563eb; }}
    .tag {{ background: #f3f4f6; border: 1px solid #d1d5db; border-radius: 4px; padding: 0.05rem 0.4rem; font-size: 0.8rem; }}
    .evidence-list {{ margin: 0.5rem 0 0; padding-left: 1.25rem; font-size: 0.84rem; }}
    table {{ width: 100%; border-collapse: collapse; margin-bottom: 1.25rem; font-size: 0.9rem; }}
    th, td {{ text-align: left; border-bottom: 1px solid #e5e7eb; padding: 0.5rem; }}
    th {{ background: #f9fafb; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.86em; }}
    .empty {{ color: #6b7280; font-style: italic; }}
  </style>
</head>
<body>
  <h1>Security Log Analysis Report</h1>
  <div class="meta">
    Source: <code>{escape(source or "auth.log")}</code> |
    Generated: {escape(generated_at)} |
    MITRE ATT&amp;CK Focus: <code>T1110</code> (Brute Force)
  </div>

  <h2>Summary</h2>
  <div class="summary-grid">
    <div class="stat"><div class="stat-label">Parsed Events</div><div class="stat-value">{parsed_count}</div></div>
    <div class="stat"><div class="stat-label">Unparsed Lines</div><div class="stat-value">{unparsed_count}</div></div>
    <div class="stat"><div class="stat-label">Total Alerts</div><div class="stat-value">{len(sorted_alerts)}</div></div>
    <div class="stat"><div class="stat-label">High</div><div class="stat-value">{severity_counts["High"]}</div></div>
    <div class="stat"><div class="stat-label">Medium</div><div class="stat-value">{severity_counts["Medium"]}</div></div>
    <div class="stat"><div class="stat-label">Low</div><div class="stat-value">{severity_counts["Low"]}</div></div>
    <div class="stat"><div class="stat-label">Unique IPs</div><div class="stat-value">{unique_ips}</div></div>
  </div>

  <h2>Alerts by Severity</h2>
  {severity_html}

  <h2>Per-IP Timeline</h2>
  {timeline_html}
</body>
</html>
"""
