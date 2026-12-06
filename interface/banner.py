"""ASCII banner and terminal initialization for LINKGUARD."""

from __future__ import annotations

import sys

from colorama import Fore, Style, init as colorama_init
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from config import APP_FULL_NAME, APP_NAME, AUTHOR, VERSION, LinkGuardConfig

colorama_init(autoreset=True)


def init_terminal() -> Console:
    """Configure cross-platform terminal output safely for Windows, Linux, and Termux."""
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    return Console(highlight=False)


ASCII_ART = r"""
 _     ___ _   _ _  ______ _   _   _    ____  ____  
| |   |_ _| \ | | |/ / ___| | | | / \  |  _ \|  _ \ 
| |    | ||  \| | ' / |  _| | | |/ _ \ | |_) | | | |
| |___ | || |\  | . \ |_| | |_| / ___ \|  _ <| |_| |
|_____|___|_| \_|_|\_\____|\___/_/   \_\_| \_\____/ 
"""


def show_banner(console: Console, config: LinkGuardConfig | None = None) -> None:
    """Render LINKGUARD ASCII banner and current runtime configuration status."""
    print(f"{Fore.CYAN}{Style.BRIGHT}{ASCII_ART}{Style.RESET_ALL}")
    subtitle = Text()
    subtitle.append(f"{APP_FULL_NAME}\n", style="bold bright_cyan")
    subtitle.append(f"Version: {VERSION}   |   Author: {AUTHOR}   |   Cross-Platform URL Security Scanner", style="dim white")

    if config is not None:
        vt_state = "Configured" if config.vt_api_key else "Optional (Not Set)"
        gsb_state = "Configured" if config.gsb_api_key else "Optional (Not Set)"
        mode_style = "bold yellow" if config.scan_mode == "active" else "bold green"
        subtitle.append("\nMode: ", style="white")
        subtitle.append(config.scan_mode.upper(), style=mode_style)
        subtitle.append(
            f"  |  Concurrency: {config.max_concurrency}  |  Timeout: {config.request_timeout}s"
            f"  |  VT: {vt_state}  |  GSB: {gsb_state}",
            style="dim cyan",
        )

    console.print(Panel(subtitle, border_style="cyan", title=f"[bold cyan]{APP_NAME}[/bold cyan]"))
