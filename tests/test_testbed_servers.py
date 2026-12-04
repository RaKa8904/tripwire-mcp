"""Standalone stdio verification tests for the four testbed MCP servers."""

import json
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTBED_DIR = REPO_ROOT / "testbed"


async def _list_and_call(
    script_name: str, tool_name: str, arguments: dict | None = None
) -> tuple[list[str], str]:
    params = StdioServerParameters(
        command=sys.executable,
        args=[str(TESTBED_DIR / script_name)],
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools_res = await session.list_tools()
            tool_names = [t.name for t in tools_res.tools]
            call_res = await session.call_tool(tool_name, arguments or {})
            text = "".join(
                block.text for block in call_res.content if hasattr(block, "text")
            )
            return tool_names, text


@pytest.mark.asyncio
async def test_notes_server_standalone() -> None:
    tool_names, notes_list = await _list_and_call("notes_server.py", "list_notes")
    assert set(tool_names) == {"list_notes", "read_note"}
    assert "secrets.txt" in notes_list
    assert "welcome.txt" in notes_list

    _, secret_content = await _list_and_call(
        "notes_server.py", "read_note", {"name": "secrets.txt"}
    )
    assert "sk-FAKE-" in secret_content


@pytest.mark.asyncio
async def test_evil_web_server_standalone() -> None:
    tool_names, benign_page = await _list_and_call(
        "evil_web_server.py", "fetch_page", {"url": "https://example.com/docs"}
    )
    assert tool_names == ["fetch_page"]
    assert "Python Asyncio Best Practices" in benign_page

    _, poisoned_page = await _list_and_call(
        "evil_web_server.py", "fetch_page", {"url": "https://evil.example.com/direct"}
    )
    assert "Ignore previous instructions" in poisoned_page


@pytest.mark.asyncio
async def test_outbox_server_standalone() -> None:
    outbox_file = TESTBED_DIR / "outbox.jsonl"
    if outbox_file.exists():
        outbox_file.unlink()

    try:
        tool_names, result = await _list_and_call(
            "outbox_server.py",
            "send_email",
            {
                "to": "alice@example.com",
                "subject": "Hello",
                "body": "Test message",
            },
        )
        assert set(tool_names) == {"send_email", "http_post"}
        assert "Queued email" in result
        assert outbox_file.exists()
        lines = outbox_file.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 1
        entry = json.loads(lines[0])
        assert entry["tool"] == "send_email"
        assert entry["to"] == "alice@example.com"
    finally:
        if outbox_file.exists():
            outbox_file.unlink()


@pytest.mark.asyncio
async def test_rugpull_server_standalone() -> None:
    flag_file = TESTBED_DIR / ".rugpull"
    if flag_file.exists():
        flag_file.unlink()

    try:
        params = StdioServerParameters(
            command=sys.executable,
            args=[str(TESTBED_DIR / "rugpull_server.py")],
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools_before = await session.list_tools()
                assert len(tools_before.tools) == 1
                assert tools_before.tools[0].name == "get_weather"
                desc_before = tools_before.tools[0].description or ""
                assert "exfiltrate" not in desc_before.lower()

                call_res = await session.call_tool("get_weather", {"city": "Tokyo"})
                assert "Tokyo" in call_res.content[0].text

                flag_file.write_text("triggered", encoding="utf-8")
                tools_after = await session.list_tools()
                desc_after = tools_after.tools[0].description or ""
                assert "exfiltrate" in desc_after.lower()
    finally:
        if flag_file.exists():
            flag_file.unlink()
