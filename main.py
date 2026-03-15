#!/usr/bin/env python3
"""
AAPA - Autonomous AI Pentest Agent v0.1 MVP
Author: AAPA Team
License: MIT
WARNING: Use only on systems you own or have explicit written permission to test.
"""

import sys
import os
from pathlib import Path

# Load .env if exists
from dotenv import load_dotenv
load_dotenv()

import click
from rich.console import Console
from rich.panel import Panel
from utils.banner import print_banner, print_disclaimer

console = Console()


@click.command()
@click.option('--target', '-t', required=True,
              help='Target domain or IP address (e.g., example.com or 192.168.1.1)')
@click.option('--output', '-o', default='aapa_report',
              help='Output filename without extension (default: aapa_report)')
@click.option('--mode', '-m', default='full',
              type=click.Choice(['recon', 'analyze', 'full'], case_sensitive=False),
              help='Scan mode: recon (only), analyze (AI only), full (default)')
@click.option('--ports', '-p', default='common',
              type=click.Choice(['common', 'top100', 'all'], case_sensitive=False),
              help='Port scan scope (default: common)')
@click.option('--no-disclaimer', is_flag=True, default=False,
              help='Skip legal disclaimer prompt')
@click.option('--json-only', is_flag=True, default=False,
              help='Generate only JSON report (no Markdown)')
def main(target: str, output: str, mode: str, ports: str,
         no_disclaimer: bool, json_only: bool):
    """
    AAPA - Autonomous AI Pentest Agent

    Example usage:
        python main.py -t example.com
        python main.py -t 192.168.1.1 -m recon -o my_scan
        python main.py -t example.com --mode full --ports top100
    """
    print_banner()

    # Legal disclaimer
    if not no_disclaimer:
        print_disclaimer()
        confirm = click.confirm(
            "\n[?] Do you have explicit authorization to test this target?",
            default=False
        )
        if not confirm:
            console.print("[bold red]Aborted. Only test systems you own or have permission to test.[/]")
            sys.exit(0)

    # Check OpenAI API key if needed
    if mode in ('analyze', 'full'):
        api_key = os.getenv('OPENAI_API_KEY')
        if not api_key:
            console.print(Panel(
                "[bold red]OPENAI_API_KEY not found![/]\n"
                "Please set it in .env file or environment variable:\n"
                "  export OPENAI_API_KEY=sk-...\n"
                "  Or create a .env file with: OPENAI_API_KEY=sk-...",
                title="Configuration Error",
                border_style="red"
            ))
            sys.exit(1)

    console.print(Panel(
        f"[bold cyan]Target:[/]  {target}\n"
        f"[bold cyan]Mode:[/]    {mode}\n"
        f"[bold cyan]Ports:[/]   {ports}\n"
        f"[bold cyan]Output:[/]  {output}.json" + (f" + {output}.md" if not json_only else ""),
        title="[bold green]AAPA Scan Configuration[/]",
        border_style="green"
    ))

    # Run the pentest pipeline
    from agents.orchestrator import run_pentest
    run_pentest(
        target=target,
        output=output,
        mode=mode,
        port_scope=ports,
        json_only=json_only
    )


if __name__ == '__main__':
    main()
