"""Command-line interface for Tripwire MCP security proxy."""

import typer
from rich.console import Console

from tripwire import __version__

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
    console.print(f"tripwire-mcp {__version__}")


if __name__ == "__main__":
    app()
