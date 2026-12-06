"""Rich and Colorama terminal output formatters for LINKGUARD."""

from __future__ import annotations

from typing import Any

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from core.models import (
    CheckStatus,
    DomainIntelResult,
    OfficialVerificationResult,
    RedirectAnalysisResult,
    RiskLevel,
    ScanReport,
    SSLResult,
)
from utils.validator import sanitize_for_display


def _risk_color(level: RiskLevel | str) -> str:
    val = level.value if isinstance(level, RiskLevel) else str(level)
    return {
        RiskLevel.LOW.value: "bright_green",
        RiskLevel.MODERATE.value: "yellow",
        RiskLevel.SUSPICIOUS.value: "orange1",
        RiskLevel.HIGH.value: "red",
        RiskLevel.CRITICAL.value: "bold white on red",
    }.get(val, "white")


def _status_style(status_str: str) -> tuple[str, str]:
    upper = status_str.upper()
    if upper in ("CLEAN", "VALID", "RESOLVED", "OFFICIAL", "NO MATCH FOUND", "NO SUSPICIOUS REDIRECT"):
        return "[+]", "green"
    if upper in ("UNKNOWN", "SKIPPED", "UNAVAILABLE"):
        return "[!]", "yellow"
    if upper in ("SUSPICIOUS", "WARNING", "OFFICIAL_INSECURE_HTTP"):
        return "[!]", "orange1"
    return "[-]", "red"


def _ssl_label(ssl_res: SSLResult) -> str:
    if ssl_res.status == CheckStatus.CLEAN and ssl_res.is_valid:
        return "VALID"
    if ssl_res.status == CheckStatus.SKIPPED:
        return "SKIPPED (PASSIVE MODE)"
    if ssl_res.status == CheckStatus.BLOCKED:
        return "BLOCKED (SSRF GUARD)"
    if not ssl_res.https_available:
        return "NOT AVAILABLE / HTTP ONLY"
    if ssl_res.status == CheckStatus.SUSPICIOUS:
        return "INVALID / UNTRUSTED"
    return ssl_res.status.value


def _dns_label(dns_res) -> str:
    if dns_res.status == CheckStatus.CLEAN:
        return "RESOLVED"
    if dns_res.status == CheckStatus.BLOCKED:
        return "BLOCKED (INTERNAL/PRIVATE IP)"
    if dns_res.status == CheckStatus.SKIPPED:
        return "SKIPPED"
    return "UNRESOLVED / ERROR"


def _phishing_label(report: ScanReport) -> str:
    if report.phishing.status == CheckStatus.CLEAN:
        return "NO MATCH FOUND"
    return f"SUSPICIOUS ({len(report.phishing.indicators)} indicator(s))"


def _malware_label(report: ScanReport) -> str:
    st = report.threat_intel.overall_status
    if st == CheckStatus.CLEAN:
        return "NO MATCH FOUND"
    if st == CheckStatus.MALICIOUS:
        return f"MALICIOUS ({', '.join(report.threat_intel.malicious_sources)})"
    if st == CheckStatus.SUSPICIOUS:
        return f"SUSPICIOUS ({', '.join(report.threat_intel.suspicious_sources)})"
    return st.value


def display_scan_report(console: Console, report: ScanReport) -> None:
    """Display comprehensive multi-layer report for a single URL."""
    console.print()
    console.print(f"[bold cyan]URL:[/bold cyan] {sanitize_for_display(report.url, 300)}")
    console.print(
        f"[dim]Scan ID: {report.scan_id}  |  Mode: {report.scan_mode.upper()}  |  Time: {report.timestamp}[/dim]\n"
    )

    summary_lines = [
        ("URL STRUCTURE", report.url_analysis.status),
        ("SSL/TLS", _ssl_label(report.ssl_check)),
        ("DNS", _dns_label(report.domain_intel.dns)),
        ("REDIRECT", report.redirect_analysis.summary),
        ("PHISHING", _phishing_label(report)),
        ("MALWARE", _malware_label(report)),
        ("OFFICIAL STATUS", report.official_check.status),
    ]

    for label, value in summary_lines:
        prefix, color = _status_style(value)
        console.print(f"[{color}]{prefix} {label}: {sanitize_for_display(value, 140)}[/{color}]")

    risk_color = _risk_color(report.risk.classification)
    console.print()
    console.print(
        Panel(
            f"[bold]RISK SCORE: {report.risk.score}/100[/bold]\n"
            f"[{risk_color}]CLASSIFICATION: {report.risk.classification.value}[/{risk_color}]\n\n"
            f"[bold white]Recommendation:[/bold white]\n"
            + "\n".join(f"• {rec}" for rec in report.risk.recommended_actions),
            border_style="red" if report.risk.score >= 60 else ("yellow" if report.risk.score >= 20 else "green"),
            title="Security Verdict",
        )
    )

    # Technical Metadata Table
    meta_table = Table(title="Domain, Network & Certificate Details", box=box.ROUNDED, show_header=True)
    meta_table.add_column("Field", style="cyan", no_wrap=True)
    meta_table.add_column("Value", style="white")
    meta_table.add_row("Main Domain", report.parsed.registered_domain or report.parsed.ascii_hostname)
    meta_table.add_row("Unicode Hostname", report.parsed.unicode_hostname or "-")
    meta_table.add_row("Final URL", sanitize_for_display(report.redirect_analysis.final_url or report.url, 200))
    meta_table.add_row("IP Addresses", ", ".join(report.domain_intel.dns.all_ips) or "N/A")
    meta_table.add_row("MX Records", ", ".join(report.domain_intel.dns.mx_records[:4]) or "N/A")
    meta_table.add_row("NS Records", ", ".join(report.domain_intel.dns.ns_records[:4]) or "N/A")
    meta_table.add_row("Registrar (RDAP)", report.domain_intel.registrar or "N/A")
    meta_table.add_row("Creation Date", report.domain_intel.creation_date or "N/A")
    meta_table.add_row(
        "Domain Age",
        f"{report.domain_intel.domain_age_days} days"
        if report.domain_intel.domain_age_days is not None
        else "N/A",
    )
    meta_table.add_row("SSL Issuer", report.ssl_check.issuer or "N/A")
    meta_table.add_row("SSL Expiration", report.ssl_check.not_after or "N/A")
    meta_table.add_row("Official Note", sanitize_for_display(report.official_check.reason, 220))
    console.print(meta_table)

    # Threat Intelligence Table
    ti_table = Table(title="Threat Intelligence Sources", box=box.ROUNDED)
    ti_table.add_column("Source", style="cyan")
    ti_table.add_column("Status", style="bold")
    ti_table.add_column("Details", style="white")
    for src in report.threat_intel.sources_checked:
        _, s_color = _status_style(src.status.value)
        ti_table.add_row(
            src.source,
            f"[{s_color}]{src.status.value}[/{s_color}]",
            sanitize_for_display(src.summary, 180),
        )
    console.print(ti_table)

    # Redirect Chain Table (if hops recorded)
    if report.redirect_analysis.hops:
        hop_table = Table(title="Redirect Chain", box=box.ROUNDED)
        hop_table.add_column("Hop", justify="right", style="cyan")
        hop_table.add_column("Type", style="magenta")
        hop_table.add_column("HTTP", justify="right")
        hop_table.add_column("URL")
        hop_table.add_column("IP")
        for hop in report.redirect_analysis.hops:
            hop_table.add_row(
                str(hop.hop),
                hop.redirect_type,
                str(hop.status_code or "-"),
                sanitize_for_display(hop.url, 120),
                hop.resolved_ip or "-",
            )
        console.print(hop_table)

    # Evidence / Risk Factors Table
    if report.risk.factors:
        ev_table = Table(title="Risk Score Breakdown & Evidence", box=box.ROUNDED)
        ev_table.add_column("Category", style="cyan")
        ev_table.add_column("Severity", style="bold")
        ev_table.add_column("Points", justify="right")
        ev_table.add_column("Evidence")
        ev_table.add_column("Source", style="dim")
        for f in report.risk.factors:
            ev_table.add_row(
                f.category,
                f.severity,
                f"+{f.points}",
                sanitize_for_display(f.evidence, 180),
                f.source,
            )
        console.print(ev_table)

    if report.threat_intel.privacy_notes:
        for note in report.threat_intel.privacy_notes:
            console.print(f"[dim cyan][Privacy Guard] {note}[/dim cyan]")

    if report.scan_errors:
        console.print("[yellow]Warnings / Source Errors:[/yellow]")
        for err in report.scan_errors:
            console.print(f"  [yellow]• {sanitize_for_display(err, 220)}[/yellow]")


def display_batch_summary(
    console: Console,
    reports: list[ScanReport],
    failures: list[tuple[str, str]],
) -> None:
    """Display summary table for multi-URL or TXT batch scans."""
    table = Table(title=f"Batch Scan Summary ({len(reports)} completed, {len(failures)} failed)", box=box.ROUNDED)
    table.add_column("#", justify="right", style="cyan")
    table.add_column("URL", max_width=45)
    table.add_column("Score", justify="right")
    table.add_column("Classification")
    table.add_column("Malware/TI")
    table.add_column("Official")
    table.add_column("SSL")

    for idx, r in enumerate(reports, start=1):
        rc = _risk_color(r.risk.classification)
        table.add_row(
            str(idx),
            sanitize_for_display(r.url, 45),
            str(r.risk.score),
            f"[{rc}]{r.risk.classification.value}[/{rc}]",
            r.threat_intel.overall_status.value,
            r.official_check.status,
            r.ssl_check.status.value,
        )
    console.print(table)

    if failures:
        console.print("\n[red]Failed / Invalid Targets:[/red]")
        for bad_url, err in failures:
            console.print(f"  [red]• {sanitize_for_display(bad_url, 100)} -> {sanitize_for_display(err, 140)}[/red]")


def display_redirect_result(console: Console, res: RedirectAnalysisResult) -> None:
    """Render standalone redirect chain analysis."""
    console.print(
        Panel(
            f"[bold]Status:[/bold] {res.status.value}\n"
            f"[bold]Summary:[/bold] {res.summary}\n"
            f"[bold]Initial URL:[/bold] {res.initial_url}\n"
            f"[bold]Final URL:[/bold] {res.final_url}\n"
            f"[bold]Hops:[/bold] {res.redirect_count} | Domain Changed: {res.domain_changed} | Downgraded HTTP: {res.downgraded_to_http}",
            title="Redirect Analysis",
            border_style="cyan",
        )
    )
    if res.hops:
        table = Table(box=box.ROUNDED)
        table.add_column("Hop", justify="right")
        table.add_column("Type")
        table.add_column("Code")
        table.add_column("URL")
        table.add_column("IP")
        table.add_column("Note")
        for h in res.hops:
            table.add_row(
                str(h.hop),
                h.redirect_type,
                str(h.status_code or "-"),
                sanitize_for_display(h.url, 90),
                h.resolved_ip or "-",
                sanitize_for_display(h.note, 90),
            )
        console.print(table)


def display_domain_intel(console: Console, intel: DomainIntelResult) -> None:
    """Render standalone DNS and RDAP domain intelligence."""
    table = Table(title=f"Domain Intelligence: {intel.domain}", box=box.ROUNDED)
    table.add_column("Attribute", style="cyan")
    table.add_column("Value")
    table.add_row("Overall Status", intel.status.value)
    table.add_row("A Records", ", ".join(intel.dns.a_records) or "-")
    table.add_row("AAAA Records", ", ".join(intel.dns.aaaa_records) or "-")
    table.add_row("MX Records", ", ".join(intel.dns.mx_records) or "-")
    table.add_row("NS Records", ", ".join(intel.dns.ns_records) or "-")
    table.add_row("Registrar", intel.registrar or "N/A")
    table.add_row("Creation Date", intel.creation_date or "N/A")
    table.add_row("Expiration Date", intel.expiration_date or "N/A")
    table.add_row(
        "Domain Age",
        f"{intel.domain_age_days} days" if intel.domain_age_days is not None else "N/A",
    )
    table.add_row("RDAP Status", ", ".join(intel.rdap_status) or "N/A")
    if intel.indicators:
        table.add_row("Indicators", "\n".join(intel.indicators))
    if intel.error:
        table.add_row("Notes/Errors", intel.error)
    console.print(table)


def display_ssl_result(console: Console, url: str, ssl_res: SSLResult) -> None:
    """Render standalone SSL/TLS certificate inspection."""
    table = Table(title=f"SSL/TLS Certificate Check: {sanitize_for_display(url, 80)}", box=box.ROUNDED)
    table.add_column("Field", style="cyan")
    table.add_column("Value")
    table.add_row("Status", ssl_res.status.value)
    table.add_row("HTTPS Available", str(ssl_res.https_available))
    table.add_row("Certificate Valid", str(ssl_res.is_valid))
    table.add_row("Hostname Match", str(ssl_res.hostname_match))
    table.add_row("Subject CN", ssl_res.subject_cn or "N/A")
    table.add_row("Issuer", ssl_res.issuer or "N/A")
    table.add_row("Valid From", ssl_res.not_before or "N/A")
    table.add_row("Valid Until", ssl_res.not_after or "N/A")
    table.add_row(
        "Days Remaining",
        str(ssl_res.days_remaining) if ssl_res.days_remaining is not None else "N/A",
    )
    table.add_row("Expired", str(ssl_res.is_expired))
    table.add_row("Self-Signed", str(ssl_res.is_self_signed))
    table.add_row("TLS Protocol / Cipher", f"{ssl_res.tls_version or '-'} / {ssl_res.cipher_name or '-'}")
    table.add_row("SANs", ", ".join(ssl_res.san_list[:8]) or "N/A")
    if ssl_res.error:
        table.add_row("Error", ssl_res.error)
    console.print(table)


def display_official_result(
    console: Console, url: str, res: OfficialVerificationResult
) -> None:
    """Render standalone Official Website Verification result."""
    _, color = _status_style(res.status)
    console.print(
        Panel(
            f"[bold]URL:[/bold] {sanitize_for_display(url, 160)}\n"
            f"[bold]Status:[/bold] [{color}]{res.status}[/{color}]\n"
            f"[bold]Entity:[/bold] {res.entity_name or 'Not matched'}\n"
            f"[bold]Category / Country:[/bold] {res.category or '-'} / {res.country or '-'}\n"
            f"[bold]Verified Domains:[/bold] {', '.join(res.official_domains) or 'N/A'}\n"
            f"[bold]Official Reference:[/bold] {res.official_reference or 'N/A'}\n"
            f"[bold]Explanation:[/bold] {res.reason}",
            title="Official Website Verification",
            border_style=color,
        )
    )


def display_history(console: Console, entries: list[dict[str, Any]]) -> None:
    """Display saved scan history table."""
    if not entries:
        console.print("[yellow]No scan history found yet.[/yellow]")
        return

    table = Table(title=f"Recent Scan History (Showing {len(entries)})", box=box.ROUNDED)
    table.add_column("#", justify="right", style="cyan")
    table.add_column("Timestamp", style="dim")
    table.add_column("Mode")
    table.add_column("URL", max_width=42)
    table.add_column("Score", justify="right")
    table.add_column("Classification")
    table.add_column("Official")
    for idx, item in enumerate(entries, start=1):
        cls_name = str(item.get("classification", ""))
        rc = _risk_color(cls_name)
        table.add_row(
            str(idx),
            str(item.get("timestamp", ""))[:19],
            str(item.get("scan_mode", "")).upper(),
            sanitize_for_display(str(item.get("url", "")), 42),
            str(item.get("risk_score", "")),
            f"[{rc}]{cls_name}[/{rc}]",
            str(item.get("official_status", "")),
        )
    console.print(table)
