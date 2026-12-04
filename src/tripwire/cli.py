"""Command-line interface for Tripwire MCP security proxy."""

import asyncio
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from tripwire import __version__
from tripwire.audit import AuditLogger
from tripwire.config import ConfigError, load_config
from tripwire.proxy import fetch_live_tools, run_proxy
from tripwire.registry import ToolRegistry, compute_tool_diff, compute_tool_hash

app = typer.Typer(
    name="tripwire",
    help="Tripwire: Security proxy for the Model Context Protocol (MCP).",
    no_args_is_help=True,
)
console = Console()


@app.callback()
def main() -> None:
    """Tripwire: Security proxy for the Model Context Protocol (MCP)."""


@app.command()
def version() -> None:
    """Print the Tripwire version."""
    typer.echo(f"tripwire-mcp {__version__}")


@app.command()
def serve(
    config: Path = typer.Option(
        Path("tripwire.yaml"),
        "--config",
        "-c",
        help="Path to the Tripwire YAML configuration file.",
    ),
) -> None:
    """Start the Tripwire MCP security proxy over stdio."""
    try:
        cfg = load_config(config)
    except ConfigError as exc:
        print(f"[tripwire] {exc}", file=sys.stderr, flush=True)
        raise typer.Exit(code=1) from exc

    run_proxy(cfg)


@app.command()
def pin(
    tool_arg: str | None = typer.Argument(
        None,
        help="Optional namespaced tool (<server>__<tool>) to approve with --approve.",
    ),
    config: Path = typer.Option(
        Path("tripwire.yaml"),
        "--config",
        "-c",
        help="Path to the Tripwire YAML configuration file.",
    ),
    show: bool = typer.Option(
        False,
        "--show",
        help="Show a table of pinned and live tools with their status.",
    ),
    diff: bool = typer.Option(
        False,
        "--diff",
        help="Show description/schema diffs for changed tools.",
    ),
    approve: bool = typer.Option(
        False,
        "--approve",
        help="Approve one tool (if specified) or all changed/new tools.",
    ),
) -> None:
    """Inspect, diff, or approve pinned downstream tool definitions."""
    try:
        cfg = load_config(config)
    except ConfigError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    if not (show or diff or approve):
        show = True

    audit = AuditLogger(cfg.paths.audit_log)
    registry = ToolRegistry(
        cfg.paths.pins_file,
        mode=cfg.policies.pinning.mode,
        audit=audit,
    )
    live_tools, unreachable = asyncio.run(fetch_live_tools(cfg))
    stored_pins = registry.pins

    if show:
        table = Table(title="Tripwire Tool Pins")
        table.add_column("Tool", style="cyan")
        table.add_column("Status", style="bold")
        table.add_column("Hash (prefix)")
        table.add_column("Approved At")

        all_names = sorted(set(stored_pins.keys()) | set(live_tools.keys()))
        for name in all_names:
            pinned = stored_pins.get(name)
            live_entry = live_tools.get(name)
            if live_entry is None:
                status_str = "[yellow]unreachable[/yellow]"
                hash_str = pinned.hash[:12] if pinned else "-"
            else:
                _srv, tool = live_entry
                live_hash = compute_tool_hash(
                    tool.name, tool.description, tool.input_schema
                )
                if pinned is None:
                    status_str = "[blue]new[/blue]"
                elif pinned.hash == live_hash:
                    status_str = "[green]ok[/green]"
                else:
                    status_str = "[red]changed[/red]"
                hash_str = live_hash[:12]
            approved_at = pinned.approved_at if pinned and pinned.approved_at else "-"
            table.add_row(name, status_str, hash_str, approved_at)

        console.print(table)
        if unreachable:
            console.print(
                f"[yellow]Unreachable servers:[/yellow] {', '.join(unreachable)}"
            )

    if diff:
        changed_found = False
        for name, (_srv, tool) in sorted(live_tools.items()):
            pinned = stored_pins.get(name)
            if pinned is None:
                continue
            live_hash = compute_tool_hash(
                tool.name, tool.description, tool.input_schema
            )
            if pinned.hash != live_hash:
                changed_found = True
                console.print(f"\n[bold red]Changed:[/bold red] {name}")
                console.print(compute_tool_diff(pinned, tool))
        if not changed_found:
            console.print("[green]No changed tool definitions detected.[/green]")

    if approve:
        if tool_arg is not None:
            if tool_arg not in live_tools:
                console.print(
                    f"[red]Tool '{tool_arg}' not found on any reachable server.[/red]"
                )
                raise typer.Exit(code=1)
            _srv, tool = live_tools[tool_arg]
            registry.approve_tool(tool_arg, tool)
            console.print(f"[green]Approved:[/green] {tool_arg}")
        else:
            approved_count = 0
            for name, (_srv, tool) in sorted(live_tools.items()):
                pinned = stored_pins.get(name)
                live_hash = compute_tool_hash(
                    tool.name, tool.description, tool.input_schema
                )
                if pinned is None or pinned.hash != live_hash:
                    registry.approve_tool(name, tool)
                    console.print(f"[green]Approved:[/green] {name}")
                    approved_count += 1
            if approved_count == 0:
                console.print("[green]All reachable tools are already approved.[/green]")


if __name__ == "__main__":
    app()
