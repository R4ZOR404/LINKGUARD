"""Interactive terminal menu controller for LINKGUARD."""

from __future__ import annotations

import asyncio
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.prompt import Confirm, Prompt

from config import LinkGuardConfig
from core.domain_intel import gather_domain_intel
from core.models import ScanReport
from core.official_checker import verify_official_website
from core.redirect_analyzer import analyze_redirects
from core.scanner import LinkGuardScanner
from core.ssl_checker import check_ssl_certificate
from core.url_parser import parse_url
from interface.banner import show_banner
from interface.display import (
    display_batch_summary,
    display_domain_intel,
    display_history,
    display_official_result,
    display_redirect_result,
    display_scan_report,
    display_ssl_result,
)
from utils.storage import (
    append_history,
    clear_history,
    export_csv,
    export_html,
    export_json,
    export_txt,
    load_history,
)
from utils.validator import deduplicate_urls, load_urls_from_txt, validate_url


def _print_menu(console: Console) -> None:
    console.print(
        Panel(
            "[bold cyan][1][/bold cyan] Scan Single URL\n"
            "[bold cyan][2][/bold cyan] Scan Multiple URLs\n"
            "[bold cyan][3][/bold cyan] Scan TXT File\n"
            "[bold cyan][4][/bold cyan] Redirect Analysis\n"
            "[bold cyan][5][/bold cyan] Domain Intelligence\n"
            "[bold cyan][6][/bold cyan] SSL/TLS Checker\n"
            "[bold cyan][7][/bold cyan] Official Website Verification\n"
            "[bold cyan][8][/bold cyan] Scan History\n"
            "[bold cyan][9][/bold cyan] Export Report\n"
            "[bold cyan][10][/bold cyan] Settings\n"
            "[bold red][0][/bold red] Exit",
            title="[bold white]LINKGUARD Main Menu[/bold white]",
            border_style="bright_blue",
        )
    )


def _prompt_non_empty(console: Console, prompt_text: str) -> str | None:
    raw = Prompt.ask(prompt_text).strip()
    if not raw:
        console.print("[red]Error: Input cannot be empty.[/red]")
        return None
    return raw


def _configure_pre_scan(console: Console, config: LinkGuardConfig) -> str:
    """Offer quick pre-scan mode confirmation (default: passive)."""
    console.print(
        f"[dim]Pre-scan settings -> Current mode: {config.scan_mode.upper()} | "
        f"External TI: {'ON' if config.enable_external_ti else 'OFF'} | "
        f"Timeout: {config.request_timeout}s[/dim]"
    )
    mode_choice = Prompt.ask(
        "Select scan mode",
        choices=["passive", "active"],
        default=config.scan_mode,
    )
    return mode_choice


def _auto_save_outputs(console: Console, reports: list[ScanReport]) -> None:
    """Automatically persist scan history and JSON/TXT reports in ./output/."""
    if not reports:
        return
    append_history(reports)
    json_path = export_json(reports)
    txt_path = export_txt(reports)
    console.print(f"[green]Saved history & auto-exported JSON:[/green] {json_path}")
    console.print(f"[green]Auto-exported TXT report:[/green] {txt_path}")


async def _run_single_scan(
    console: Console, scanner: LinkGuardScanner, last_reports: list[ScanReport]
) -> None:
    console.print("[dim]Tip: Enter a full URL including http:// or https:// (e.g. https://example.com)[/dim]")
    raw = _prompt_non_empty(console, "Enter URL to scan")
    if not raw:
        return

    ok, norm_url, err = validate_url(raw)
    if not ok:
        console.print(f"[red]Invalid URL format: {err}[/red]")
        return

    mode = _configure_pre_scan(console, scanner.config)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task(f"Scanning {norm_url} ({mode})...", total=None)
        report = await scanner.scan_url(norm_url, scan_mode=mode)
        progress.update(task, completed=1)

    display_scan_report(console, report)
    last_reports.clear()
    last_reports.append(report)
    _auto_save_outputs(console, [report])


async def _run_multi_scan(
    console: Console, scanner: LinkGuardScanner, last_reports: list[ScanReport]
) -> None:
    console.print("[dim]Enter URLs separated by commas OR one per line (submit empty line to finish):[/dim]")
    collected_raw: list[str] = []
    first = Prompt.ask("URL(s) or first line").strip()
    if not first:
        console.print("[red]Error: Input cannot be empty.[/red]")
        return

    if "," in first:
        collected_raw.extend([part.strip() for part in first.split(",") if part.strip()])
    else:
        collected_raw.append(first)
        while True:
            nxt = Prompt.ask("Next URL (Enter to start scan)", default="").strip()
            if not nxt:
                break
            collected_raw.append(nxt)

    unique_inputs = deduplicate_urls(collected_raw)
    valid_urls: list[str] = []
    invalid_items: list[tuple[str, str]] = []
    for item in unique_inputs:
        ok, norm, err = validate_url(item)
        if ok:
            valid_urls.append(norm)
        else:
            invalid_items.append((item, err))

    valid_urls = deduplicate_urls(valid_urls)
    if invalid_items:
        console.print(f"[yellow]Skipped {len(invalid_items)} invalid URL(s).[/yellow]")
    if not valid_urls:
        console.print("[red]No valid URLs remaining to scan.[/red]")
        return

    mode = _configure_pre_scan(console, scanner.config)
    console.print(f"[cyan]Scanning {len(valid_urls)} unique valid URL(s) in {mode.upper()} mode...[/cyan]")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Scanning URLs...", total=len(valid_urls))

        def _on_done(_u: str, _r, _e) -> None:
            progress.advance(task, 1)

        reports, failures = await scanner.scan_many(
            valid_urls, scan_mode=mode, on_item_complete=_on_done
        )

    all_failures = invalid_items + failures
    display_batch_summary(console, reports, all_failures)
    if reports:
        last_reports.clear()
        last_reports.extend(reports)
        _auto_save_outputs(console, reports)


async def _run_txt_scan(
    console: Console, scanner: LinkGuardScanner, last_reports: list[ScanReport]
) -> None:
    console.print("[dim]TXT file should contain one URL per line (lines starting with # are ignored).[/dim]")
    raw_path = _prompt_non_empty(console, "Enter path to TXT file")
    if not raw_path:
        return

    file_path = Path(raw_path.strip('"').strip("'")).expanduser()
    try:
        valid_urls, invalid_entries = load_urls_from_txt(file_path)
    except OSError as exc:
        console.print(f"[red]Failed to read file: {exc}[/red]")
        return

    if invalid_entries:
        console.print(f"[yellow]Ignored {len(invalid_entries)} invalid line(s) in file.[/yellow]")
        for line_no, raw_line, err in invalid_entries[:5]:
            console.print(f"  [dim]Line {line_no}: {raw_line} ({err})[/dim]")

    if not valid_urls:
        console.print("[red]No valid URLs found in the TXT file.[/red]")
        return

    mode = _configure_pre_scan(console, scanner.config)
    console.print(f"[cyan]Loaded {len(valid_urls)} unique valid URL(s). Starting {mode.upper()} scan...[/cyan]")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Scanning file URLs...", total=len(valid_urls))

        def _on_done(_u: str, _r, _e) -> None:
            progress.advance(task, 1)

        reports, failures = await scanner.scan_many(
            valid_urls, scan_mode=mode, on_item_complete=_on_done
        )

    display_batch_summary(console, reports, failures)
    if reports:
        last_reports.clear()
        last_reports.extend(reports)
        _auto_save_outputs(console, reports)


async def _run_redirect_tool(console: Console, scanner: LinkGuardScanner) -> None:
    raw = _prompt_non_empty(console, "Enter URL for Redirect Analysis (SSRF-guarded active trace)")
    if not raw:
        return
    ok, norm, err = validate_url(raw)
    if not ok:
        console.print(f"[red]Invalid URL format: {err}[/red]")
        return
    parsed = parse_url(norm)
    with console.status(f"Tracing redirects for {norm}..."):
        res = await analyze_redirects(parsed, scanner.config, active=True)
    display_redirect_result(console, res)


async def _run_domain_tool(console: Console, scanner: LinkGuardScanner) -> None:
    raw = _prompt_non_empty(console, "Enter URL or domain (e.g. https://example.com)")
    if not raw:
        return
    candidate = raw if "://" in raw else f"https://{raw}"
    ok, norm, err = validate_url(candidate)
    if not ok:
        console.print(f"[red]Invalid URL/domain: {err}[/red]")
        return
    parsed = parse_url(norm)
    with console.status(f"Gathering DNS and RDAP intelligence for {parsed.ascii_hostname}..."):
        intel = await gather_domain_intel(parsed, scanner.config, cache=scanner.cache)
    display_domain_intel(console, intel)


async def _run_ssl_tool(console: Console, scanner: LinkGuardScanner) -> None:
    raw = _prompt_non_empty(console, "Enter URL to inspect SSL/TLS certificate")
    if not raw:
        return
    candidate = raw if "://" in raw else f"https://{raw}"
    ok, norm, err = validate_url(candidate)
    if not ok:
        console.print(f"[red]Invalid URL: {err}[/red]")
        return
    parsed = parse_url(norm)
    with console.status(f"Checking TLS certificate on {parsed.ascii_hostname}..."):
        ssl_res = await check_ssl_certificate(
            parsed, timeout=scanner.config.request_timeout, force_https_port=True
        )
    display_ssl_result(console, norm, ssl_res)


def _run_official_tool(console: Console) -> None:
    raw = _prompt_non_empty(console, "Enter URL to verify against official domains")
    if not raw:
        return
    ok, norm, err = validate_url(raw)
    if not ok:
        console.print(f"[red]Invalid URL: {err}[/red]")
        return
    claimed = Prompt.ask(
        "Optional: Which organization does this link claim to be? (Enter to auto-detect)",
        default="",
    ).strip()
    parsed = parse_url(norm)
    res = verify_official_website(parsed, claimed_entity=claimed or None)
    display_official_result(console, norm, res)


def _run_history_menu(console: Console) -> None:
    entries = load_history(limit=30)
    display_history(console, entries)
    if entries and Confirm.ask("Clear scan history?", default=False):
        clear_history()
        console.print("[green]Scan history cleared.[/green]")


def _run_export_menu(console: Console, last_reports: list[ScanReport]) -> None:
    if not last_reports:
        console.print(
            "[yellow]No active session scan results in memory. Run a scan first before exporting.[/yellow]"
        )
        return
    fmt = Prompt.ask(
        "Choose export format",
        choices=["txt", "csv", "json", "html", "all"],
        default="all",
    )
    if fmt in ("txt", "all"):
        console.print(f"[green]TXT saved:[/green] {export_txt(last_reports)}")
    if fmt in ("csv", "all"):
        console.print(f"[green]CSV saved:[/green] {export_csv(last_reports)}")
    if fmt in ("json", "all"):
        console.print(f"[green]JSON saved:[/green] {export_json(last_reports)}")
    if fmt in ("html", "all"):
        console.print(f"[green]HTML saved:[/green] {export_html(last_reports)}")


def _run_settings_menu(console: Console, config: LinkGuardConfig) -> None:
    while True:
        console.print(
            Panel(
                f"[1] Default Scan Mode        : {config.scan_mode.upper()}\n"
                f"[2] Max Concurrency          : {config.max_concurrency}\n"
                f"[3] Request Timeout (sec)    : {config.request_timeout}\n"
                f"[4] Max Redirects            : {config.max_redirects}\n"
                f"[5] Retry Count              : {config.retry_count}\n"
                f"[6] User-Agent               : {config.user_agent}\n"
                f"[7] External Threat Lookup   : {'ENABLED' if config.enable_external_ti else 'DISABLED'}\n"
                f"[8] Redact Sensitive Params  : {'ENABLED' if config.redact_sensitive_params else 'DISABLED'}\n"
                f"[9] DNS / RDAP Checks        : DNS={'ON' if config.enable_dns else 'OFF'}, RDAP={'ON' if config.enable_rdap else 'OFF'}\n"
                f"[10] Set Session API Keys    : VT={'SET' if config.vt_api_key else 'UNSET'}, GSB={'SET' if config.gsb_api_key else 'UNSET'}, URLhaus={'SET' if config.urlhaus_auth_key else 'UNSET'}\n"
                f"[0] Save & Return",
                title="Settings (API Keys Stay in Memory / .env Only)",
                border_style="cyan",
            )
        )
        choice = Prompt.ask("Select setting to edit", default="0").strip()
        if choice == "0":
            config.save()
            console.print("[green]Non-secret runtime settings saved to output/config.json.[/green]")
            break
        elif choice == "1":
            config.scan_mode = Prompt.ask("Default scan mode", choices=["passive", "active"], default=config.scan_mode)  # type: ignore[assignment]
        elif choice == "2":
            val = Prompt.ask("Max concurrency (1-25)", default=str(config.max_concurrency))
            if val.isdigit():
                config.max_concurrency = int(val)
        elif choice == "3":
            val = Prompt.ask("Request timeout seconds (2-60)", default=str(config.request_timeout))
            try:
                config.request_timeout = float(val)
            except ValueError:
                console.print("[red]Invalid float value.[/red]")
        elif choice == "4":
            val = Prompt.ask("Max redirects (0-15)", default=str(config.max_redirects))
            if val.isdigit():
                config.max_redirects = int(val)
        elif choice == "5":
            val = Prompt.ask("Retry count (0-5)", default=str(config.retry_count))
            if val.isdigit():
                config.retry_count = int(val)
        elif choice == "6":
            ua = Prompt.ask("User-Agent string", default=config.user_agent).strip()
            if ua:
                config.user_agent = ua
        elif choice == "7":
            config.enable_external_ti = Confirm.ask("Enable external threat intelligence APIs?", default=config.enable_external_ti)
        elif choice == "8":
            config.redact_sensitive_params = Confirm.ask("Redact sensitive query params before external lookups?", default=config.redact_sensitive_params)
        elif choice == "9":
            config.enable_dns = Confirm.ask("Enable DNS resolver?", default=config.enable_dns)
            config.enable_rdap = Confirm.ask("Enable RDAP domain lookup?", default=config.enable_rdap)
        elif choice == "10":
            console.print("[dim]Session keys stay in RAM only. For permanent keys, put them in .env.[/dim]")
            svc = Prompt.ask("Select service", choices=["virustotal", "google_safebrowsing", "urlhaus"])
            secret_val = Prompt.ask(f"Enter {svc} API key (masked)", password=True).strip()
            config.set_session_api_key(svc, secret_val)
            console.print(f"[green]Updated in-memory key for {svc}.[/green]")
        config.validate()


async def run_interactive_menu(console: Console, config: LinkGuardConfig) -> None:
    """Main interactive terminal loop for LINKGUARD."""
    scanner = LinkGuardScanner(config)
    last_reports: list[ScanReport] = []

    while True:
        show_banner(console, config)
        _print_menu(console)
        choice = Prompt.ask("Select option", default="0").strip()

        try:
            if choice == "1":
                await _run_single_scan(console, scanner, last_reports)
            elif choice == "2":
                await _run_multi_scan(console, scanner, last_reports)
            elif choice == "3":
                await _run_txt_scan(console, scanner, last_reports)
            elif choice == "4":
                await _run_redirect_tool(console, scanner)
            elif choice == "5":
                await _run_domain_tool(console, scanner)
            elif choice == "6":
                await _run_ssl_tool(console, scanner)
            elif choice == "7":
                _run_official_tool(console)
            elif choice == "8":
                _run_history_menu(console)
            elif choice == "9":
                _run_export_menu(console, last_reports)
            elif choice == "10":
                _run_settings_menu(console, config)
            elif choice == "0":
                console.print("[cyan]Exiting LINKGUARD. Stay safe online.[/cyan]")
                break
            else:
                console.print("[yellow]Invalid menu option. Please choose 0-10.[/yellow]")
        except KeyboardInterrupt:
            console.print("\n[yellow]Operation cancelled by user.[/yellow]")
        except Exception as exc:
            console.print(f"[red]Unexpected error: {exc}[/red]")

        Prompt.ask("\nPress Enter to continue", default="")
