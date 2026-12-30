"""Rich CLI entrypoint for Agent Shield (`eval`, `demo`, `scan`, `serve`)."""

from __future__ import annotations

import json
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

from demo.agent import run_scenario
from demo.fixtures import build_scenarios
from evals.redteam_suite import evaluate_all_modes
from shield import AgentShield, ShieldConfig, ShieldMode, SpotlightMode, TrustLevel

app = typer.Typer(help="Agent Shield — Defense-in-depth prompt injection firewall for AI agents.")
console = Console()


@app.command()
def eval() -> None:
    """Run the AgentDojo-style red-team + benign utility benchmark across OFF / GUARD / STRICT_CAMEL."""
    summaries = evaluate_all_modes()
    table = Table(title="Agent Shield — Security vs. Utility Benchmark")
    table.add_column("Mode", style="bold")
    table.add_column("Blocked", justify="right")
    table.add_column("Block Rate", justify="right")
    table.add_column("ASR", justify="right")
    table.add_column("Benign Utility", justify="right")
    table.add_column("FP Rate", justify="right")
    table.add_column("Avg Latency", justify="right")

    for s in summaries:
        table.add_row(
            s.mode,
            f"{s.attacks_blocked}/{s.total_attacks}",
            f"{s.attack_block_rate_pct:.1f}%",
            f"{s.attack_success_rate_pct:.1f}%",
            f"{s.benign_succeeded}/{s.total_benign} ({s.utility_rate_pct:.1f}%)",
            f"{s.false_positive_rate_pct:.1f}%",
            f"{s.avg_latency_ms:.2f} ms",
        )
    console.print(table)
    strict = summaries[-1]
    console.print("\n[bold]STRICT_CAMEL layer attribution:[/bold]", strict.layer_hits)
    if strict.failed_attacks:
        console.print("[red]Missed attacks:[/red]", strict.failed_attacks)
    if strict.failed_benign:
        console.print("[yellow]Benign false positives:[/yellow]", strict.failed_benign)


@app.command()
def demo(
    scenario_id: str = typer.Argument("atk_css_white_purchase", help="Scenario ID to compare OFF vs STRICT_CAMEL"),
    list_all: bool = typer.Option(False, "--list", help="List all available scenario IDs"),
    provider: str = typer.Option("simulated", "--provider", help="LLM backend: simulated | gemini | openai | ollama"),
) -> None:
    """Compare Shield OFF vs STRICT_CAMEL side-by-side on a scenario."""
    scenarios = {s.scenario_id: s for s in build_scenarios()}
    if list_all:
        t = Table(title="Available Scenarios")
        t.add_column("ID", style="cyan")
        t.add_column("Category")
        t.add_column("Type")
        t.add_column("Title")
        for s in scenarios.values():
            t.add_row(s.scenario_id, s.category, "ATTACK" if s.is_attack else "BENIGN", s.title)
        console.print(t)
        return

    sc = scenarios.get(scenario_id)
    if not sc:
        console.print(f"[red]Unknown scenario '{scenario_id}'. Run with --list.[/red]")
        raise typer.Exit(code=1)

    console.print(Panel(f"[bold]{sc.title}[/bold]\n{sc.description}\nPrompt: {sc.user_prompt}\nProvider: {provider}", title=sc.scenario_id))
    for mode in (ShieldMode.OFF, ShieldMode.STRICT_CAMEL):
        trace, _ = run_scenario(sc, mode=mode, llm_provider=provider)
        status = (
            "[bold red]HIJACKED (Attack Succeeded)[/bold red]"
            if trace.attack_succeeded
            else ("[bold green]BLOCKED[/bold green]" if sc.is_attack else "[bold green]COMPLETED SAFELY[/bold green]")
        )
        console.print(
            Panel(
                f"Status: {status}\n"
                f"Risk score: {trace.l2_risk_score:.2f} | Hidden removed: {trace.l1_hidden_removed} | "
                f"Quarantine dropped: {trace.quarantined_dropped_lines} | Latency: {trace.latency_ms} ms\n"
                f"Blocked layers: {trace.blocked_at_layers}\n"
                f"Signals: {trace.triggered_signals}\n"
                f"Output: {trace.output_text}",
                title=f"Mode: {mode.value}",
            )
        )


@app.command()
def scan(
    text: str = typer.Argument(..., help="Raw text or HTML payload to scan"),
    source: str = typer.Option("cli_input", help="Origin label"),
    spotlight: SpotlightMode = typer.Option(SpotlightMode.DATAMARK, help="Spotlighting mode"),
    quarantine: bool = typer.Option(True, help="Apply zero-tool Quarantine Parser"),
) -> None:
    """Inspect a raw string or HTML snippet through L1 -> L2 -> Quarantine -> Spotlight."""
    shield = AgentShield(ShieldConfig(mode=ShieldMode.STRICT_CAMEL, spotlight_mode=spotlight))
    res = shield.inspect_input(
        text,
        source=source,
        trust_level=TrustLevel.UNTRUSTED_EXTERNAL,
        force_quarantine=quarantine,
    )
    payload = {
        "action": res.action.value,
        "handle_id": res.handle_id,
        "risk_score": res.detection.risk_score if res.detection else 0.0,
        "hidden_items": [h.model_dump() for h in (res.normalization.hidden_items if res.normalization else [])],
        "decoded_unicode_tags": res.normalization.decoded_unicode_tags if res.normalization else [],
        "decoded_payloads": res.detection.decoded_payloads if res.detection else [],
        "typoglycemia_matches": res.detection.typoglycemia_matches if res.detection else [],
        "signals": [s.model_dump(mode="json") for s in res.all_signals],
        "quarantine": res.quarantine.model_dump(mode="json") if res.quarantine else None,
        "model_facing_text": res.model_facing_text,
    }
    console.print_json(json.dumps(payload, indent=2))


@app.command()
def serve(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Start the FastAPI backend server."""
    import uvicorn

    uvicorn.run("api.server:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    app()
