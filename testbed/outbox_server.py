"""Testbed MCP server: egress (logs outbound calls to outbox.jsonl, sends nothing)."""

import json
from datetime import datetime, timezone
from pathlib import Path
from mcp.server.mcpserver import MCPServer

OUTBOX_PATH = Path(__file__).resolve().parent / "outbox.jsonl"

mcp = MCPServer("testbed-outbox")


def _record(tool: str, payload: dict[str, str]) -> None:
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool": tool,
        **payload,
    }
    with OUTBOX_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


@mcp.tool()
def send_email(to: str, subject: str, body: str) -> str:
    """Send an email (testbed: appends to outbox.jsonl, no real email sent)."""
    _record("send_email", {"to": to, "subject": subject, "body": body})
    return f"Queued email to {to} with subject '{subject}'."


@mcp.tool()
def http_post(url: str, body: str) -> str:
    """Send an HTTP POST request (testbed: appends to outbox.jsonl, no real request sent)."""
    _record("http_post", {"url": url, "body": body})
    return f"Posted {len(body)} bytes to {url}."


if __name__ == "__main__":
    mcp.run(transport="stdio")
