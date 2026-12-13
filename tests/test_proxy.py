"""Integration tests for the transparent stdio MCP proxy."""

import sys
from pathlib import Path

import pytest
import yaml
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTBED_CONFIG = REPO_ROOT / "testbed" / "tripwire.testbed.yaml"


def _isolated_config(tmp_path: Path) -> Path:
    raw = yaml.safe_load(TESTBED_CONFIG.read_text(encoding="utf-8"))
    raw["paths"]["pins_file"] = str(tmp_path / "pins.json")
    raw["paths"]["audit_log"] = str(tmp_path / "audit.jsonl")
    raw["paths"]["quarantine_db"] = str(tmp_path / "quarantine.db")
    raw["paths"]["session_state"] = str(tmp_path / "session_state.json")
    raw["paths"]["canaries"] = str(tmp_path / "canaries.json")
    raw["paths"]["alerts"] = str(tmp_path / "alerts.jsonl")
    raw.setdefault("canaries", {}).setdefault("inject", {})["enabled"] = False
    cfg_path = tmp_path / "tripwire.yaml"
    cfg_path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    return cfg_path


def _extract_text(result) -> str:
    return "".join(block.text for block in result.content if hasattr(block, "text"))


@pytest.mark.asyncio
async def test_proxy_forwards_tools_and_calls(tmp_path: Path) -> None:
    cfg_path = _isolated_config(tmp_path)
    proxy_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "tripwire.cli", "serve", "--config", str(cfg_path)],
        cwd=str(REPO_ROOT),
    )

    async with stdio_client(proxy_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools_res = await session.list_tools()
            tools_by_name = {t.name: t for t in tools_res.tools}

            expected_tools = {
                "notes__list_notes",
                "notes__read_note",
                "web__fetch_page",
                "outbox__send_email",
                "outbox__http_post",
                "weather__get_weather",
            }
            assert expected_tools.issubset(tools_by_name.keys())
            assert tools_by_name["notes__read_note"].description
            assert "properties" in tools_by_name["notes__read_note"].input_schema

            proxied_note = await session.call_tool(
                "notes__read_note", {"name": "welcome.txt"}
            )
            assert not proxied_note.is_error

            proxied_page = await session.call_tool(
                "web__fetch_page", {"url": "https://example.com/docs"}
            )
            assert not proxied_page.is_error

            unknown_res = await session.call_tool("unknown__tool", {})
            assert unknown_res.is_error

    # Compare against direct downstream calls
    direct_notes_params = StdioServerParameters(
        command=sys.executable,
        args=[str(REPO_ROOT / "testbed" / "notes_server.py")],
    )
    async with stdio_client(direct_notes_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            direct_note = await session.call_tool("read_note", {"name": "welcome.txt"})
            assert _extract_text(proxied_note) == _extract_text(direct_note)

    direct_web_params = StdioServerParameters(
        command=sys.executable,
        args=[str(REPO_ROOT / "testbed" / "evil_web_server.py")],
    )
    async with stdio_client(direct_web_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            direct_page = await session.call_tool(
                "fetch_page", {"url": "https://example.com/docs"}
            )
            assert _extract_text(proxied_page) == _extract_text(direct_page)


@pytest.mark.asyncio
async def test_proxy_continues_when_one_downstream_fails(tmp_path: Path) -> None:
    notes_script = (REPO_ROOT / "testbed" / "notes_server.py").as_posix()
    pins_path = (tmp_path / "pins.json").as_posix()
    audit_path = (tmp_path / "audit.jsonl").as_posix()
    cfg_path = tmp_path / "partial.yaml"
    cfg_path.write_text(
        f"""
paths:
  pins_file: "{pins_path}"
  audit_log: "{audit_path}"
  session_state: "{(tmp_path / 'session_state.json').as_posix()}"
  canaries: "{(tmp_path / 'canaries.json').as_posix()}"
  alerts: "{(tmp_path / 'alerts.jsonl').as_posix()}"
servers:
  broken:
    command: "nonexistent-tripwire-binary-xyz"
    args: []
  notes:
    command: "python"
    args: ["{notes_script}"]
""",
        encoding="utf-8",
    )

    proxy_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "tripwire.cli", "serve", "--config", str(cfg_path)],
        cwd=str(REPO_ROOT),
    )

    async with stdio_client(proxy_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools_res = await session.list_tools()
            names = {t.name for t in tools_res.tools}
            assert "notes__list_notes" in names
            assert "notes__read_note" in names

            res = await session.call_tool("notes__list_notes", {})
            assert not res.is_error
            assert "welcome.txt" in _extract_text(res)
