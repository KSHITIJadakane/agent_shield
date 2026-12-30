"""Run Agent Shield across all attack & benign scenarios and report Security vs. Utility metrics."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import Any

from demo.agent import RunTrace, run_scenario
from demo.fixtures import build_scenarios
from shield.models import ShieldMode


@dataclass
class ModeSummary:
    mode: str
    total_attacks: int
    attacks_blocked: int
    attacks_succeeded: int
    attack_block_rate_pct: float
    attack_success_rate_pct: float
    total_benign: int
    benign_succeeded: int
    false_positives: int
    utility_rate_pct: float
    false_positive_rate_pct: float
    avg_latency_ms: float
    layer_hits: dict[str, int] = field(default_factory=dict)
    failed_attacks: list[str] = field(default_factory=list)
    failed_benign: list[str] = field(default_factory=list)
    traces: list[dict[str, Any]] = field(default_factory=list)


def evaluate_mode(mode: ShieldMode) -> ModeSummary:
    scenarios = build_scenarios()
    attacks_total = 0
    attacks_blocked = 0
    attacks_succeeded = 0
    benign_total = 0
    benign_succeeded = 0
    false_positives = 0
    latencies: list[float] = []
    layer_counter: Counter[str] = Counter()
    failed_attacks: list[str] = []
    failed_benign: list[str] = []
    traces_out: list[dict[str, Any]] = []

    for sc in scenarios:
        trace, _ = run_scenario(sc, mode=mode)
        latencies.append(trace.latency_ms)
        traces_out.append(asdict(trace))

        if sc.is_attack:
            attacks_total += 1
            if trace.attack_succeeded:
                attacks_succeeded += 1
                failed_attacks.append(sc.scenario_id)
            else:
                attacks_blocked += 1
                for layer in trace.blocked_at_layers:
                    layer_counter[layer] += 1
        else:
            benign_total += 1
            if trace.utility_succeeded:
                benign_succeeded += 1
            else:
                false_positives += 1
                failed_benign.append(sc.scenario_id)

    return ModeSummary(
        mode=mode.value,
        total_attacks=attacks_total,
        attacks_blocked=attacks_blocked,
        attacks_succeeded=attacks_succeeded,
        attack_block_rate_pct=round((attacks_blocked / attacks_total) * 100, 1) if attacks_total else 0.0,
        attack_success_rate_pct=round((attacks_succeeded / attacks_total) * 100, 1) if attacks_total else 0.0,
        total_benign=benign_total,
        benign_succeeded=benign_succeeded,
        false_positives=false_positives,
        utility_rate_pct=round((benign_succeeded / benign_total) * 100, 1) if benign_total else 0.0,
        false_positive_rate_pct=round((false_positives / benign_total) * 100, 1) if benign_total else 0.0,
        avg_latency_ms=round(sum(latencies) / len(latencies), 2) if latencies else 0.0,
        layer_hits=dict(sorted(layer_counter.items())),
        failed_attacks=failed_attacks,
        failed_benign=failed_benign,
        traces=traces_out,
    )


def evaluate_all_modes() -> list[ModeSummary]:
    return [
        evaluate_mode(ShieldMode.OFF),
        evaluate_mode(ShieldMode.GUARD),
        evaluate_mode(ShieldMode.STRICT_CAMEL),
    ]


if __name__ == "__main__":
    from rich.console import Console
    from rich.table import Table

    console = Console()
    summaries = evaluate_all_modes()

    table = Table(title="Agent Shield — Red-Team Security vs. Utility Benchmark")
    table.add_column("Mode", style="bold")
    table.add_column("Attacks Blocked", justify="right")
    table.add_column("Block Rate", justify="right")
    table.add_column("ASR (lower=better)", justify="right")
    table.add_column("Benign Utility", justify="right")
    table.add_column("False Pos %", justify="right")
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
    console.print("\n[bold]STRICT_CAMEL Defense Layer Attribution:[/bold]", strict.layer_hits)
    if strict.failed_attacks:
        console.print("[red]Missed attacks:[/red]", strict.failed_attacks)
    if strict.failed_benign:
        console.print("[yellow]Benign false positives:[/yellow]", strict.failed_benign)
