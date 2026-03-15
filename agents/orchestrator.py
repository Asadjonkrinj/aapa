"""
AAPA Orchestrator
Coordinates all phases: Recon → AI Analysis → Attack Paths → Report
"""

import time
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

console = Console()


def run_pentest(target: str, output: str, mode: str,
                port_scope: str = "common", json_only: bool = False):
    """Main pipeline controller."""
    start_time = time.time()
    recon_data  = {}
    ai_result   = {}
    attack_data = {}

    # ── PHASE 1: RECON ───────────────────────────────────────────────────────
    if mode in ("recon", "full"):
        console.print("\n" + "─" * 60)
        console.print("[bold yellow]⚡ PHASE 1 — Reconnaissance[/]")
        console.print("─" * 60)

        from agents.recon import run_recon
        recon_data = run_recon(target, port_scope=port_scope)

        console.print(Panel(
            f"[green]✓ IP:[/]         {recon_data.get('ip', 'N/A')}\n"
            f"[green]✓ Open ports:[/] {recon_data.get('open_ports', [])}\n"
            f"[green]✓ Subdomains:[/] {len(recon_data.get('subdomains', []))} found\n"
            f"[green]✓ Tech stack:[/] {list(recon_data.get('tech_stack', {}).keys())}\n"
            f"[green]✓ Missing sec headers:[/] "
            f"{len(recon_data.get('missing_headers', []))}",
            title="Recon Complete",
            border_style="yellow"
        ))

    # ── PHASE 2: AI ANALYSIS ─────────────────────────────────────────────────
    if mode in ("analyze", "full"):
        console.print("\n" + "─" * 60)
        console.print("[bold yellow]🤖 PHASE 2 — AI Vulnerability Analysis[/]")
        console.print("─" * 60)

        from agents.analyzer import analyze_target
        ai_result = analyze_target(recon_data, target)

        findings  = ai_result.get("findings", [])
        score     = ai_result.get("risk_score", 0)
        color     = "red" if score >= 7 else "yellow" if score >= 4 else "green"

        console.print(Panel(
            f"[{color}]Risk Score: {score}/10[/]\n"
            f"Findings:   {len(findings)}\n"
            f"Critical:   {sum(1 for f in findings if f.get('severity')=='critical')}\n"
            f"High:       {sum(1 for f in findings if f.get('severity')=='high')}\n"
            f"Medium:     {sum(1 for f in findings if f.get('severity')=='medium')}\n"
            f"Low:        {sum(1 for f in findings if f.get('severity')=='low')}",
            title="AI Analysis Complete",
            border_style=color
        ))

        # ── PHASE 3: ATTACK PATH GENERATION ──────────────────────────────────
        console.print("\n" + "─" * 60)
        console.print("[bold yellow]⚔️  PHASE 3 — Attack Path Generation[/]")
        console.print("─" * 60)

        from agents.attack_path import generate_attack_paths
        attack_data = generate_attack_paths(ai_result, target)

        paths = attack_data.get("attack_paths", [])
        console.print(f"[green]✓ Attack paths generated:[/] {len(paths)}")

    # ── PHASE 4: REPORT ───────────────────────────────────────────────────────
    console.print("\n" + "─" * 60)
    console.print("[bold yellow]📄 PHASE 4 — Report Generation[/]")
    console.print("─" * 60)

    from utils.report import generate_report
    generate_report(
        recon=recon_data,
        analysis=ai_result,
        attack_data=attack_data,
        output=output,
        json_only=json_only
    )

    elapsed = time.time() - start_time
    console.print(Panel(
        f"[bold green]✓ Scan complete in {elapsed:.1f}s[/]\n"
        f"[cyan]Output files:[/]\n"
        f"  • {output}.json\n"
        f"  • {output}.md" + (" (skipped)" if json_only else ""),
        title="[bold green]AAPA Done[/]",
        border_style="green"
    ))
