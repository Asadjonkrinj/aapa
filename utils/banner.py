"""
AAPA Banner and Disclaimer utilities
"""

from rich.console import Console
from rich.text import Text
from rich.panel import Panel

console = Console()

BANNER = r"""
     _____      _____      _____      _____
    /  _  \    /  _  \    |  __ \    /  _  \
   /  /_\  \  /  /_\  \   | |__) |  /  /_\  \
  /  _____  \/  _____  \  |  ___/  /  _____  \
 /__/     \__\__/     \__\ |_|     /__/     \__\

     Autonomous AI Pentest Agent  v0.1 MVP
"""

BANNER_SIMPLE = """
╔═══════════════════════════════════════════════╗
║   █████╗   █████╗  ██████╗  █████╗            ║
║  ██╔══██╗ ██╔══██╗ ██╔══██╗██╔══██╗           ║
║  ███████║ ███████║ ██████╔╝███████║           ║
║  ██╔══██║ ██╔══██║ ██╔═══╝ ██╔══██║           ║
║  ██║  ██║ ██║  ██║ ██║     ██║  ██║           ║
║  ╚═╝  ╚═╝ ╚═╝  ╚═╝ ╚═╝     ╚═╝  ╚═╝           ║
║                                               ║
║   Autonomous AI Pentest Agent  v0.1 MVP       ║
║   Powered by GPT-4o  |  Python 3.13           ║
╚═══════════════════════════════════════════════╝
"""


def print_banner():
    console.print(f"[bold cyan]{BANNER_SIMPLE}[/]")
    console.print("[dim]  https://github.com/asadjonkrinj/aapa[/]")
    console.print()


def print_disclaimer():
    console.print(Panel(
        "[bold red]⚠  LEGAL DISCLAIMER  ⚠[/]\n\n"
        "This tool is intended for [bold]authorized security testing ONLY[/].\n\n"
        "You must have [bold]explicit written permission[/] from the target system\n"
        "owner before running any scans or tests.\n\n"
        "Unauthorized use is [bold red]ILLEGAL[/] and may result in criminal\n"
        "prosecution under applicable computer crime laws.\n\n"
        "The authors of AAPA accept [bold]NO LIABILITY[/] for misuse.\n\n"
        "[dim]By continuing you confirm you have proper authorization.[/]",
        title="[bold red]WARNING[/]",
        border_style="red",
        expand=False
    ))
