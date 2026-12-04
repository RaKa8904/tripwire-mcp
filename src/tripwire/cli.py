"""Command-line interface for Tripwire MCP security proxy."""

import sys
from pathlib import Path

import typer
from rich.console import Console

from tripwire import __version__
from tripwire.config import ConfigError, load_config
from tripwire.proxy import run_proxy

app = typer.Typer(
    name="tripwire",
    help="Tripwire: Security proxy for the Model Context Protocol (MCP).",
    no_args_is_help=True,
)
console = Console(stderr=True)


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


if __name__ == "__main__":
    app()
