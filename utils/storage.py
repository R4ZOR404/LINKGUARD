"""Report export (TXT, CSV, JSON, HTML) and scan history storage for LINKGUARD."""

from __future__ import annotations

import csv
import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import (
    APP_FULL_NAME,
    AUTHOR,
    CSV_DIR,
    HISTORY_DIR,
    JSON_DIR,
    REPORTS_DIR,
    TXT_DIR,
    VERSION,
    ensure_directories,
)
from core.models import RiskLevel, ScanReport
from utils.validator import sanitize_for_display

HISTORY_FILE = HISTORY_DIR / "scan_history.json"


def _timestamp_slug() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


def _risk_badge_color(classification: str) -> str:
    mapping = {
        RiskLevel.LOW.value: "#22c55e",
        RiskLevel.MODERATE.value: "#eab308",
        RiskLevel.SUSPICIOUS.value: "#f97316",
        RiskLevel.HIGH.value: "#ef4444",
        RiskLevel.CRITICAL.value: "#dc2626",
    }
    return mapping.get(classification, "#64748b")


def append_history(reports: list[ScanReport], history_file: Path = HISTORY_FILE) -> None:
    """Append compact scan summaries and full references to local history file."""
    ensure_directories()
    existing: list[dict[str, Any]] = []
    if history_file.exists():
        try:
            loaded = json.loads(history_file.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                existing = loaded
        except (OSError, json.JSONDecodeError):
            existing = []

    for report in reports:
        existing.append(
            {
                "scan_id": report.scan_id,
                "timestamp": report.timestamp,
                "scan_mode": report.scan_mode,
                "url": sanitize_for_display(report.url, 300),
                "domain": report.parsed.registered_domain or report.parsed.hostname,
                "final_url": sanitize_for_display(report.redirect_analysis.final_url or report.url, 300),
                "risk_score": report.risk.score,
                "classification": report.risk.classification.value,
                "official_status": report.official_check.status,
                "threat_status": report.threat_intel.overall_status.value,
                "report_data": report.to_dict(),
            }
        )

    # Keep the most recent 200 entries to prevent unbounded growth
    trimmed = existing[-200:]
    history_file.parent.mkdir(parents=True, exist_ok=True)
    history_file.write_text(
        json.dumps(trimmed, indent=2, ensure_ascii=False, default=str),
        encoding="utf-8",
    )


def load_history(
    limit: int = 50, history_file: Path = HISTORY_FILE
) -> list[dict[str, Any]]:
    """Load recent scan history entries (newest first)."""
    if not history_file.exists():
        return []
    try:
        loaded = json.loads(history_file.read_text(encoding="utf-8"))
        if not isinstance(loaded, list):
            return []
        return list(reversed(loaded[-limit:]))
    except (OSError, json.JSONDecodeError):
        return []


def clear_history(history_file: Path = HISTORY_FILE) -> None:
    """Clear stored scan history."""
    if history_file.exists():
        history_file.write_text("[]", encoding="utf-8")


def export_json(
    reports: list[ScanReport], filename: str | None = None, output_dir: Path = JSON_DIR
) -> Path:
    """Export one or more scan reports to formatted JSON."""
    ensure_directories()
    output_dir.mkdir(parents=True, exist_ok=True)
    name = filename or f"linkguard_scan_{_timestamp_slug()}.json"
    if not name.endswith(".json"):
        name += ".json"
    path = output_dir / name

    payload = {
        "tool": APP_FULL_NAME,
        "version": VERSION,
        "author": AUTHOR,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_urls": len(reports),
        "results": [r.to_dict() for r in reports],
    }
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False, default=str),
        encoding="utf-8",
    )
    return path


def export_csv(
    reports: list[ScanReport], filename: str | None = None, output_dir: Path = CSV_DIR
) -> Path:
    """Export scan summary rows to CSV."""
    ensure_directories()
    output_dir.mkdir(parents=True, exist_ok=True)
    name = filename or f"linkguard_scan_{_timestamp_slug()}.csv"
    if not name.endswith(".csv"):
        name += ".csv"
    path = output_dir / name

    fieldnames = [
        "scan_id",
        "timestamp",
        "scan_mode",
        "url",
        "main_domain",
        "ip_addresses",
        "final_url",
        "redirect_count",
        "ssl_status",
        "dns_status",
        "phishing_status",
        "malware_status",
        "official_status",
        "risk_score",
        "risk_classification",
        "sources_checked",
        "scan_errors",
        "recommended_actions",
    ]
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in reports:
            writer.writerow(
                {
                    "scan_id": r.scan_id,
                    "timestamp": r.timestamp,
                    "scan_mode": r.scan_mode,
                    "url": r.url,
                    "main_domain": r.parsed.registered_domain or r.parsed.hostname,
                    "ip_addresses": "; ".join(r.domain_intel.dns.all_ips),
                    "final_url": r.redirect_analysis.final_url or r.url,
                    "redirect_count": r.redirect_analysis.redirect_count,
                    "ssl_status": r.ssl_check.status.value,
                    "dns_status": r.domain_intel.dns.status.value,
                    "phishing_status": r.phishing.status.value,
                    "malware_status": r.threat_intel.overall_status.value,
                    "official_status": r.official_check.status,
                    "risk_score": r.risk.score,
                    "risk_classification": r.risk.classification.value,
                    "sources_checked": "; ".join(r.sources_checked),
                    "scan_errors": "; ".join(r.scan_errors),
                    "recommended_actions": " | ".join(r.risk.recommended_actions),
                }
            )
    return path


def export_txt(
    reports: list[ScanReport], filename: str | None = None, output_dir: Path = TXT_DIR
) -> Path:
    """Export human-readable TXT security report."""
    ensure_directories()
    output_dir.mkdir(parents=True, exist_ok=True)
    name = filename or f"linkguard_report_{_timestamp_slug()}.txt"
    if not name.endswith(".txt"):
        name += ".txt"
    path = output_dir / name

    lines: list[str] = [
        "=" * 78,
        f"{APP_FULL_NAME} v{VERSION} (Author: {AUTHOR})",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        f"Total URLs Scanned: {len(reports)}",
        "=" * 78,
        "",
    ]

    for idx, r in enumerate(reports, start=1):
        lines.extend(
            [
                f"[{idx}] URL: {r.url}",
                f"Scan ID        : {r.scan_id}",
                f"Timestamp      : {r.timestamp}",
                f"Scan Mode      : {r.scan_mode.upper()}",
                f"Main Domain    : {r.parsed.registered_domain or r.parsed.hostname}",
                f"IP Addresses   : {', '.join(r.domain_intel.dns.all_ips) or 'N/A'}",
                f"Final URL      : {r.redirect_analysis.final_url or r.url}",
                f"URL Structure  : {r.url_analysis.status}",
                f"SSL/TLS Status : {r.ssl_check.status.value}",
                f"DNS Status     : {r.domain_intel.dns.status.value}",
                f"Redirect       : {r.redirect_analysis.status.value} ({r.redirect_analysis.summary})",
                f"Phishing       : {r.phishing.status.value}",
                f"Malware/TI     : {r.threat_intel.overall_status.value}",
                f"Official Check : {r.official_check.status}",
                f"RISK SCORE     : {r.risk.score}/100",
                f"CLASSIFICATION : {r.risk.classification.value}",
                "",
                "--- DNS Information ---",
                f"A     : {', '.join(r.domain_intel.dns.a_records) or '-'}",
                f"AAAA  : {', '.join(r.domain_intel.dns.aaaa_records) or '-'}",
                f"MX    : {', '.join(r.domain_intel.dns.mx_records) or '-'}",
                f"NS    : {', '.join(r.domain_intel.dns.ns_records) or '-'}",
                "",
                "--- Domain Intelligence (RDAP) ---",
                f"Registrar      : {r.domain_intel.registrar or 'N/A'}",
                f"Created        : {r.domain_intel.creation_date or 'N/A'}",
                f"Domain Age     : {f'{r.domain_intel.domain_age_days} days' if r.domain_intel.domain_age_days is not None else 'N/A'}",
                "",
                "--- Redirect Chain ---",
            ]
        )
        if r.redirect_analysis.hops:
            for hop in r.redirect_analysis.hops:
                lines.append(
                    f"  Hop {hop.hop}: [{hop.redirect_type}] {hop.status_code or '-'} -> {hop.url} (IP: {hop.resolved_ip or '-'})"
                )
        else:
            lines.append("  No HTTP hops recorded.")

        lines.extend(["", "--- Risk Factors & Evidence ---"])
        if r.risk.factors:
            for factor in r.risk.factors:
                lines.append(
                    f"  * [{factor.severity}] (+{factor.points}) {factor.category}: {factor.evidence} (Source: {factor.source})"
                )
        else:
            lines.append("  No elevated risk factors detected.")

        lines.extend(["", "--- Threat Intelligence Sources ---"])
        for src in r.threat_intel.sources_checked:
            lines.append(f"  * {src.source}: {src.status.value} - {src.summary}")

        lines.extend(["", "--- Recommended Actions ---"])
        for action in r.risk.recommended_actions:
            lines.append(f"  - {action}")

        if r.scan_errors:
            lines.extend(["", "--- Scan Errors ---"])
            for err in r.scan_errors:
                lines.append(f"  ! {err}")

        lines.extend(["", "-" * 78, ""])

    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def export_html(
    reports: list[ScanReport], filename: str | None = None, output_dir: Path = REPORTS_DIR
) -> Path:
    """Export standalone HTML security report with full XSS escaping."""
    ensure_directories()
    output_dir.mkdir(parents=True, exist_ok=True)
    name = filename or f"linkguard_report_{_timestamp_slug()}.html"
    if not name.endswith(".html"):
        name += ".html"
    path = output_dir / name

    cards_html: list[str] = []
    for r in reports:
        badge_color = _risk_badge_color(r.risk.classification.value)
        factors_rows = "".join(
            f"<tr><td>{html.escape(f.category)}</td>"
            f"<td>{html.escape(f.severity)}</td>"
            f"<td>+{f.points}</td>"
            f"<td>{html.escape(f.evidence)}</td>"
            f"<td>{html.escape(f.source)}</td></tr>"
            for f in r.risk.factors
        ) or '<tr><td colspan="5">No risk factors recorded.</td></tr>'

        ti_rows = "".join(
            f"<tr><td>{html.escape(s.source)}</td>"
            f"<td><strong>{html.escape(s.status.value)}</strong></td>"
            f"<td>{html.escape(s.summary)}</td></tr>"
            for s in r.threat_intel.sources_checked
        ) or '<tr><td colspan="3">No threat intelligence sources queried.</td></tr>'

        hops_rows = "".join(
            f"<tr><td>{h.hop}</td>"
            f"<td>{html.escape(h.redirect_type)}</td>"
            f"<td>{html.escape(str(h.status_code or '-'))}</td>"
            f"<td><code>{html.escape(h.url)}</code></td>"
            f"<td>{html.escape(h.resolved_ip or '-')}</td></tr>"
            for h in r.redirect_analysis.hops
        ) or '<tr><td colspan="5">No redirect hops recorded.</td></tr>'

        recs_html = "".join(
            f"<li>{html.escape(a)}</li>" for a in r.risk.recommended_actions
        )
        errors_html = (
            "<ul>" + "".join(f"<li>{html.escape(e)}</li>" for e in r.scan_errors) + "</ul>"
            if r.scan_errors
            else "<p>None</p>"
        )

        cards_html.append(
            f"""
            <section class="card">
              <div class="card-header">
                <div>
                  <h2><code>{html.escape(r.url)}</code></h2>
                  <p class="meta">Scan ID: {html.escape(r.scan_id)} | Mode: {html.escape(r.scan_mode.upper())} | Time: {html.escape(r.timestamp)}</p>
                </div>
                <div class="score-badge" style="background:{badge_color};">
                  <div class="score-num">{r.risk.score}/100</div>
                  <div class="score-lbl">{html.escape(r.risk.classification.value)}</div>
                </div>
              </div>

              <div class="grid">
                <div class="kv"><span>Main Domain</span><strong>{html.escape(r.parsed.registered_domain or r.parsed.hostname)}</strong></div>
                <div class="kv"><span>IP Addresses</span><strong>{html.escape(', '.join(r.domain_intel.dns.all_ips) or 'N/A')}</strong></div>
                <div class="kv"><span>Final URL</span><strong><code>{html.escape(r.redirect_analysis.final_url or r.url)}</code></strong></div>
                <div class="kv"><span>URL Structure</span><strong>{html.escape(r.url_analysis.status)}</strong></div>
                <div class="kv"><span>SSL/TLS</span><strong>{html.escape(r.ssl_check.status.value)}</strong></div>
                <div class="kv"><span>DNS</span><strong>{html.escape(r.domain_intel.dns.status.value)}</strong></div>
                <div class="kv"><span>Phishing Check</span><strong>{html.escape(r.phishing.status.value)}</strong></div>
                <div class="kv"><span>Malware / TI</span><strong>{html.escape(r.threat_intel.overall_status.value)}</strong></div>
                <div class="kv"><span>Official Status</span><strong>{html.escape(r.official_check.status)}</strong></div>
                <div class="kv"><span>Domain Age</span><strong>{html.escape(f'{r.domain_intel.domain_age_days} days' if r.domain_intel.domain_age_days is not None else 'N/A')}</strong></div>
                <div class="kv"><span>Registrar</span><strong>{html.escape(r.domain_intel.registrar or 'N/A')}</strong></div>
                <div class="kv"><span>SSL Issuer</span><strong>{html.escape(r.ssl_check.issuer or 'N/A')}</strong></div>
              </div>

              <h3>Risk Evidence &amp; Reasoning</h3>
              <table>
                <thead><tr><th>Category</th><th>Severity</th><th>Weight</th><th>Evidence</th><th>Source</th></tr></thead>
                <tbody>{factors_rows}</tbody>
              </table>

              <h3>Threat Intelligence Sources</h3>
              <table>
                <thead><tr><th>Source</th><th>Status</th><th>Details</th></tr></thead>
                <tbody>{ti_rows}</tbody>
              </table>

              <h3>Redirect Chain</h3>
              <table>
                <thead><tr><th>Hop</th><th>Type</th><th>HTTP</th><th>URL</th><th>Resolved IP</th></tr></thead>
                <tbody>{hops_rows}</tbody>
              </table>

              <h3>Recommended Actions</h3>
              <ul>{recs_html}</ul>

              <h3>Scan Errors</h3>
              {errors_html}
            </section>
            """
        )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{html.escape(APP_FULL_NAME)} Report</title>
  <style>
    :root {{ --bg:#0b1120; --card:#111827; --border:#1f2937; --text:#e5e7eb; --muted:#9ca3af; --accent:#38bdf8; }}
    body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:var(--bg); color:var(--text); margin:0; padding:24px; line-height:1.5; }}
    .container {{ max-width:1100px; margin:0 auto; }}
    header {{ border-bottom:1px solid var(--border); padding-bottom:16px; margin-bottom:24px; }}
    h1 {{ margin:0; color:var(--accent); font-size:1.6rem; }}
    .meta {{ color:var(--muted); font-size:0.9rem; margin:4px 0 0; }}
    .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; margin-bottom:24px; }}
    .card-header {{ display:flex; justify-content:space-between; align-items:flex-start; gap:16px; flex-wrap:wrap; margin-bottom:16px; }}
    .card-header h2 {{ margin:0; font-size:1.1rem; word-break:break-all; }}
    .score-badge {{ color:#fff; border-radius:10px; padding:10px 16px; text-align:center; min-width:140px; }}
    .score-num {{ font-size:1.4rem; font-weight:700; }}
    .score-lbl {{ font-size:0.8rem; font-weight:600; letter-spacing:0.05em; }}
    .grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(220px, 1fr)); gap:10px; margin:16px 0; }}
    .kv {{ background:#0f172a; border:1px solid var(--border); border-radius:8px; padding:8px 12px; }}
    .kv span {{ display:block; color:var(--muted); font-size:0.75rem; }}
    .kv strong {{ font-size:0.9rem; word-break:break-word; }}
    table {{ width:100%; border-collapse:collapse; margin:10px 0 18px; font-size:0.88rem; }}
    th, td {{ border:1px solid var(--border); padding:8px 10px; text-align:left; vertical-align:top; }}
    th {{ background:#0f172a; color:var(--accent); }}
    code {{ background:#0f172a; padding:2px 6px; border-radius:4px; word-break:break-all; }}
    h3 {{ margin:18px 0 8px; color:#cbd5e1; font-size:1rem; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>{html.escape(APP_FULL_NAME)}</h1>
      <p class="meta">Version {html.escape(VERSION)} | Author: {html.escape(AUTHOR)} | Generated: {html.escape(datetime.now(timezone.utc).isoformat())} | URLs: {len(reports)}</p>
    </header>
    {''.join(cards_html)}
  </div>
</body>
</html>
"""
    path.write_text(doc, encoding="utf-8")
    return path
