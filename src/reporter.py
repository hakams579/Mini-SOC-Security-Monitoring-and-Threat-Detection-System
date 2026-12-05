"""Terminal and file report exporters for Mini SOC analysis results."""

from __future__ import annotations

import csv
import html
import json
import sys
from pathlib import Path

from src.models import Alert, AnalysisResult, Severity

_ANSI_COLORS = {
    Severity.CRITICAL.value: "\033[91;1m",
    Severity.HIGH.value: "\033[93;1m",
    Severity.MEDIUM.value: "\033[96m",
    Severity.LOW.value: "\033[92m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"


def filter_alerts(alerts: list[Alert], min_severity: Severity | None) -> list[Alert]:
    """Return alerts meeting or exceeding the requested minimum severity."""
    if min_severity is None:
        return list(alerts)
    return [alert for alert in alerts if alert.severity.rank >= min_severity.rank]


def render_terminal_report(
    result: AnalysisResult,
    alerts: list[Alert],
    use_color: bool = True,
) -> str:
    """Format a human-readable SOC triage summary for terminal output."""
    color_on = use_color and sys.stdout.isatty()
    bold = _BOLD if color_on else ""
    dim = _DIM if color_on else ""
    reset = _RESET if color_on else ""

    def badge(sev: Severity) -> str:
        label = f"[{sev.value:<8}]"
        if not color_on:
            return label
        return f"{_ANSI_COLORS[sev.value]}{label}{reset}"

    sev_counts = result.stats.get("severity_counts", {})
    lines = [
        f"{bold}========================================================================{reset}",
        f"{bold}                     MINI SOC - SECURITY OPERATIONS REPORT              {reset}",
        f"{bold}========================================================================{reset}",
        (
            f"Events Analyzed : {result.auth_events_count} authentication | "
            f"{result.network_events_count} network"
        ),
        (
            f"Alerts Triggered: {len(alerts)} "
            f"(CRITICAL: {sev_counts.get('CRITICAL', 0)}, "
            f"HIGH: {sev_counts.get('HIGH', 0)}, "
            f"MEDIUM: {sev_counts.get('MEDIUM', 0)}, "
            f"LOW: {sev_counts.get('LOW', 0)})"
        ),
        f"Max Risk Score  : {result.stats.get('max_risk_score', 0)} / 100",
    ]

    top_ips = result.stats.get("top_failing_ips", [])
    if top_ips:
        formatted = ", ".join(f"{item['ip']} ({item['count']})" for item in top_ips[:3])
        lines.append(f"Top Failing IPs : {formatted}")

    if result.warnings:
        lines.append(f"{dim}Ingestion Warnings: {len(result.warnings)}{reset}")
        for warn in result.warnings[:5]:
            lines.append(f"  - {warn}")

    lines.append(f"{bold}------------------------------------------------------------------------{reset}")
    if not alerts:
        lines.append("No alerts matched the current severity filter.")
        return "\n".join(lines)

    for alert in alerts:
        lines.append(
            f"{badge(alert.severity)} {bold}{alert.alert_id}{reset} "
            f"({alert.rule_id} | Risk {alert.risk_score}/100) - {alert.title}"
        )
        lines.append(
            f"  Time: {alert.timestamp.isoformat(sep=' ')} | IP: {alert.source_ip} | "
            f"User: {alert.username} | MITRE: {alert.mitre_technique}"
        )
        lines.append(f"  Detail: {alert.description}")
        for item in alert.evidence:
            lines.append(f"    * {item}")
        lines.append(f"  Action: {alert.recommended_action}")
        lines.append("")

    return "\n".join(lines).rstrip()


def export_json_report(
    result: AnalysisResult,
    output_path: Path,
    alerts: list[Alert] | None = None,
) -> Path:
    """Write the analysis payload to a formatted JSON file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = result.to_dict()
    if alerts is not None:
        payload["alerts_count"] = len(alerts)
        payload["alerts"] = [alert.to_dict() for alert in alerts]
    with output_path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
    return output_path


def export_csv_report(alerts: list[Alert], output_path: Path) -> Path:
    """Write alerts to a flat CSV file suitable for spreadsheet/SIEM import."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "alert_id",
        "rule_id",
        "severity",
        "risk_score",
        "timestamp",
        "title",
        "source_ip",
        "username",
        "mitre_tactic",
        "mitre_technique",
        "description",
        "recommended_action",
        "evidence",
    ]
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for alert in alerts:
            row = alert.to_dict()
            row["evidence"] = " | ".join(alert.evidence)
            writer.writerow(row)
    return output_path


def export_html_dashboard(
    result: AnalysisResult,
    alerts: list[Alert],
    output_path: Path,
) -> Path:
    """Generate a standalone interactive HTML SOC incident dashboard."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    sev_counts = result.stats.get("severity_counts", {})
    top_ips = result.stats.get("top_failing_ips", [])
    top_users = result.stats.get("top_targeted_users", [])

    def _bar_rows(items: list[dict], label_key: str) -> str:
        if not items:
            return "<p class='muted'>No failed activity recorded.</p>"
        peak = max(item["count"] for item in items) or 1
        rows = []
        for item in items:
            pct = int((item["count"] / peak) * 100)
            label = html.escape(str(item[label_key]))
            rows.append(
                f"<div class='bar-row'>"
                f"<span class='bar-label'>{label}</span>"
                f"<div class='bar-track'><div class='bar-fill' style='width:{pct}%'></div></div>"
                f"<span class='bar-count'>{item['count']}</span>"
                f"</div>"
            )
        return "".join(rows)

    alert_rows = []
    for alert in alerts:
        sev = alert.severity.value
        evidence_html = "".join(f"<li>{html.escape(ev)}</li>" for ev in alert.evidence)
        alert_rows.append(
            f"<tr class='alert-row' data-severity='{sev}' "
            f"data-search='{html.escape((alert.title + ' ' + alert.source_ip + ' ' + alert.username + ' ' + alert.rule_id).lower())}'>"
            f"<td><span class='sev sev-{sev.lower()}'>{sev}</span></td>"
            f"<td><strong>{html.escape(alert.alert_id)}</strong><br><span class='muted'>{html.escape(alert.rule_id)}</span></td>"
            f"<td>{alert.risk_score}</td>"
            f"<td>{html.escape(alert.timestamp.strftime('%Y-%m-%d %H:%M:%S'))}</td>"
            f"<td><strong>{html.escape(alert.title)}</strong><div class='muted'>{html.escape(alert.description)}</div>"
            f"<ul class='ev-list'>{evidence_html}</ul>"
            f"<div class='action-box'><strong>Playbook:</strong> {html.escape(alert.recommended_action)}</div></td>"
            f"<td><code>{html.escape(alert.source_ip)}</code></td>"
            f"<td>{html.escape(alert.username)}</td>"
            f"<td><span class='muted'>{html.escape(alert.mitre_technique)}</span></td>"
            f"</tr>"
        )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mini SOC Triage Dashboard</title>
<style>
  :root {{
    --bg: #0b1120; --panel: #111827; --border: #1f2937; --text: #e5e7eb;
    --muted: #9ca3af; --crit: #ef4444; --high: #f59e0b; --med: #06b6d4; --low: #22c55e;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }}
  .wrap {{ max-width: 1280px; margin: 0 auto; }}
  header {{ display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 12px; margin-bottom: 20px; }}
  h1 {{ margin: 0; font-size: 1.6rem; letter-spacing: 0.02em; }}
  .muted {{ color: var(--muted); font-size: 0.85rem; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 14px; margin-bottom: 20px; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
  .kpi-val {{ font-size: 1.7rem; font-weight: 700; margin-top: 4px; }}
  .grid-2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 14px; margin-bottom: 20px; }}
  .bar-row {{ display: grid; grid-template-columns: 140px 1fr 36px; align-items: center; gap: 10px; margin: 8px 0; font-size: 0.88rem; }}
  .bar-track {{ height: 8px; background: #1f2937; border-radius: 99px; overflow: hidden; }}
  .bar-fill {{ height: 100%; background: linear-gradient(90deg, #38bdf8, #818cf8); border-radius: 99px; }}
  .bar-count {{ text-align: right; color: var(--muted); }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 12px; }}
  .btn {{ background: var(--panel); color: var(--text); border: 1px solid var(--border); padding: 6px 12px; border-radius: 6px; cursor: pointer; font-size: 0.85rem; }}
  .btn.active {{ border-color: #38bdf8; background: #172554; }}
  input[type=search] {{ margin-left: auto; background: var(--panel); border: 1px solid var(--border); color: var(--text); padding: 7px 12px; border-radius: 6px; min-width: 240px; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 12px; border-bottom: 1px solid var(--border); vertical-align: top; font-size: 0.9rem; }}
  th {{ background: #0f172a; color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; }}
  .sev {{ display: inline-block; padding: 3px 8px; border-radius: 99px; font-size: 0.75rem; font-weight: 700; }}
  .sev-critical {{ background: rgba(239,68,68,.2); color: var(--crit); }}
  .sev-high {{ background: rgba(245,158,11,.2); color: var(--high); }}
  .sev-medium {{ background: rgba(6,182,212,.2); color: var(--med); }}
  .sev-low {{ background: rgba(34,197,94,.2); color: var(--low); }}
  .ev-list {{ margin: 6px 0; padding-left: 18px; color: #cbd5e1; font-size: 0.83rem; }}
  .action-box {{ margin-top: 6px; padding: 6px 10px; background: #0f172a; border-left: 3px solid #38bdf8; border-radius: 4px; font-size: 0.83rem; }}
  code {{ background: #1e293b; padding: 2px 6px; border-radius: 4px; font-size: 0.83rem; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Mini SOC Security Operations Dashboard</h1>
      <div class="muted">Auth events: {result.auth_events_count} &middot; Network events: {result.network_events_count}</div>
    </div>
    <div class="muted">Max Risk Score: <strong>{result.stats.get('max_risk_score', 0)}/100</strong></div>
  </header>

  <section class="kpis">
    <div class="card"><div class="muted">Total Alerts</div><div class="kpi-val">{len(alerts)}</div></div>
    <div class="card"><div class="muted">Critical</div><div class="kpi-val" style="color:var(--crit)">{sev_counts.get('CRITICAL', 0)}</div></div>
    <div class="card"><div class="muted">High</div><div class="kpi-val" style="color:var(--high)">{sev_counts.get('HIGH', 0)}</div></div>
    <div class="card"><div class="muted">Medium</div><div class="kpi-val" style="color:var(--med)">{sev_counts.get('MEDIUM', 0)}</div></div>
    <div class="card"><div class="muted">Low</div><div class="kpi-val" style="color:var(--low)">{sev_counts.get('LOW', 0)}</div></div>
  </section>

  <section class="grid-2">
    <div class="card">
      <strong>Top Failing Source IPs</strong>
      {_bar_rows(top_ips, "ip")}
    </div>
    <div class="card">
      <strong>Top Targeted Accounts</strong>
      {_bar_rows(top_users, "username")}
    </div>
  </section>

  <div class="toolbar">
    <button class="btn active" data-filter="ALL">All</button>
    <button class="btn" data-filter="CRITICAL">Critical</button>
    <button class="btn" data-filter="HIGH">High</button>
    <button class="btn" data-filter="MEDIUM">Medium</button>
    <button class="btn" data-filter="LOW">Low</button>
    <input id="searchBox" type="search" placeholder="Filter by IP, user, rule, title...">
  </div>

  <table>
    <thead>
      <tr>
        <th>Severity</th><th>Alert</th><th>Risk</th><th>Timestamp</th>
        <th>Summary &amp; Evidence</th><th>Source IP</th><th>User</th><th>MITRE ATT&amp;CK</th>
      </tr>
    </thead>
    <tbody id="alertTable">
      {"".join(alert_rows) or "<tr><td colspan='8' class='muted'>No alerts triggered.</td></tr>"}
    </tbody>
  </table>
</div>
<script>
  const buttons = document.querySelectorAll('.btn[data-filter]');
  const searchBox = document.getElementById('searchBox');
  const rows = document.querySelectorAll('.alert-row');
  let activeSeverity = 'ALL';

  function applyFilters() {{
    const q = searchBox.value.trim().toLowerCase();
    rows.forEach(row => {{
      const sevMatch = activeSeverity === 'ALL' || row.dataset.severity === activeSeverity;
      const textMatch = !q || row.dataset.search.includes(q);
      row.style.display = (sevMatch && textMatch) ? '' : 'none';
    }});
  }}

  buttons.forEach(btn => {{
    btn.addEventListener('click', () => {{
      buttons.forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      activeSeverity = btn.dataset.filter;
      applyFilters();
    }});
  }});
  searchBox.addEventListener('input', applyFilters);
</script>
</body>
</html>
"""
    output_path.write_text(html_doc, encoding="utf-8")
    return output_path
