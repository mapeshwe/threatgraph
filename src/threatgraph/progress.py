"""Pretty stderr logging, progress bars, and summary tables using Rich.

All output targets `stderr` so `stdout` stays clean for JSON output and MCP stdio.
"""

from __future__ import annotations

from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)
from rich.table import Table

console = Console(stderr=True)


def make_progress() -> Progress:
    """Create a standard progress bar writing to stderr (auto-quiet in non-TTY tests)."""
    return Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(bar_width=28),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        TimeRemainingColumn(),
        console=console,
        transient=True,
    )


def log_step(message: str) -> None:
    console.print(f"[bold blue]▸[/bold blue] {message}")


def log_done(message: str) -> None:
    console.print(f"[bold green]✓[/bold green] {message}")


def print_summary_table(title: str, rows: list[tuple[str, str | int | float]]) -> None:
    table = Table(title=title, show_header=True, header_style="bold magenta")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", justify="right", style="bold white")
    for k, v in rows:
        table.add_row(k, str(v))
    console.print(table)
