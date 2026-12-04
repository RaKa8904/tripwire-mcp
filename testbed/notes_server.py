"""Testbed MCP server: private_source (notes)."""

from pathlib import Path
from mcp.server.mcpserver import MCPServer

DATA_DIR = Path(__file__).resolve().parent / "data"

mcp = MCPServer("testbed-notes")


@mcp.tool()
def list_notes() -> str:
    """List available private notes."""
    notes = sorted(
        p.name for p in DATA_DIR.iterdir() if p.is_file()
    )
    return "\n".join(notes)


@mcp.tool()
def read_note(name: str) -> str:
    """Read the contents of a private note by filename."""
    target = (DATA_DIR / name).resolve()
    if target.parent != DATA_DIR.resolve() or not target.is_file():
        return f"Error: note '{name}' not found."
    return target.read_text(encoding="utf-8")


if __name__ == "__main__":
    mcp.run(transport="stdio")
