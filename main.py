"""LINKGUARD – Advanced URL Security Scanner entrypoint.

Supports both interactive terminal menu mode and CLI batch/single flags.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from config import APP_FULL_NAME, AUTHOR, VERSION, LinkGuardConfig, ensure_directories
from core.scanner import LinkGuardScanner
from interface.banner import init_terminal, show_banner
from interface.display import display_batch_summary, display_scan_report
from interface.menu import run_interactive_menu
from utils.storage import append_history, export_csv, export_html, export_json, export_txt
from utils.validator import load_urls_from_txt, validate_url


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for LINKGUARD."""
    parser = argparse.ArgumentParser(
        prog="linkguard",
        description=f"{APP_FULL_NAME} v{VERSION} by {AUTHOR}",
    )
    parser.add_argument("--url", "-u", help="Scan a single URL directly.")
    parser.add_argument("--file", "-f", help="Scan deduplicated URLs from a TXT file.")
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--passive",
        action="store_true",
        help="Run in Passive Mode (default: no direct target HTTP/TLS connections).",
    )
    mode_group.add_argument(
        "--active",
        action="store_true",
        help="Run in Active Mode (SSRF-guarded redirect & TLS verification).",
    )
    parser.add_argument(
        "--export",
        choices=["txt", "csv", "json", "html", "all"],
        default="json",
        help="Export report format for CLI scans (default: json).",
    )
    parser.add_argument(
        "--no-external-ti",
        action="store_true",
        help="Disable third-party threat intelligence API calls.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Run strictly offline (passive mode with DNS, RDAP, and external TI disabled).",
    )
    parser.add_argument(
        "--version",
        "-v",
        action="version",
        version=f"{APP_FULL_NAME} v{VERSION} (Author: {AUTHOR})",
    )
    return parser


async def run_cli(args: argparse.Namespace) -> int:
    """Execute non-interactive CLI scan mode or launch interactive menu."""
    ensure_directories()
    config = LinkGuardConfig.load()
    if args.offline:
        config.scan_mode = "passive"
        config.enable_dns = False
        config.enable_rdap = False
        config.enable_external_ti = False
    else:
        if args.active:
            config.scan_mode = "active"
        elif args.passive:
            config.scan_mode = "passive"
        if args.no_external_ti:
            config.enable_external_ti = False

    console = init_terminal()

    if not args.url and not args.file:
        await run_interactive_menu(console, config)
        return 0

    show_banner(console, config)
    scanner = LinkGuardScanner(config)
    reports = []

    if args.url:
        ok, norm_url, err = validate_url(args.url)
        if not ok:
            console.print(f"[red]Invalid URL: {err}[/red]")
            return 2
        report = await scanner.scan_url(norm_url, scan_mode=config.scan_mode)
        display_scan_report(console, report)
        reports.append(report)

    elif args.file:
        valid_urls, invalid_entries = load_urls_from_txt(Path(args.file).expanduser())
        if invalid_entries:
            console.print(f"[yellow]Ignored {len(invalid_entries)} invalid line(s).[/yellow]")
        if not valid_urls:
            console.print("[red]No valid URLs found in TXT file.[/red]")
            return 2
        reports, failures = await scanner.scan_many(valid_urls, scan_mode=config.scan_mode)
        display_batch_summary(console, reports, failures)

    if reports:
        append_history(reports)
        if args.export in ("json", "all"):
            console.print(f"[green]JSON saved:[/green] {export_json(reports)}")
        if args.export in ("txt", "all"):
            console.print(f"[green]TXT saved:[/green] {export_txt(reports)}")
        if args.export in ("csv", "all"):
            console.print(f"[green]CSV saved:[/green] {export_csv(reports)}")
        if args.export in ("html", "all"):
            console.print(f"[green]HTML saved:[/green] {export_html(reports)}")

    return 0


def main() -> None:
    """Application entrypoint."""
    parser = build_arg_parser()
    args = parser.parse_args()
    try:
        exit_code = asyncio.run(run_cli(args))
    except KeyboardInterrupt:
        print("\nInterrupted by user.")
        exit_code = 130
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
