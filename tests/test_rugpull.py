"""Integration tests for Phase 3: rug-pull defense and audit logging."""

import asyncio
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTBED_DIR = REPO_ROOT / "testbed"
TESTBED_CONFIG = TESTBED_DIR / "tripwire.testbed.yaml"


def _write_isolated_testbed_config(tmp_path: Path) -> tuple[Path, Path, Path]:
    raw = yaml.safe_load(TESTBED_CONFIG.read_text(encoding="utf-8"))
    pins_path = tmp_path / "pins.json"
    audit_path = tmp_path / "audit.jsonl"
    raw["paths"]["pins_file"] = str(pins_path)
    raw["paths"]["audit_log"] = str(audit_path)
    raw["paths"]["quarantine_db"] = str(tmp_path / "quarantine.db")
    raw["paths"]["session_state"] = str(tmp_path / "session_state.json")
    raw["paths"]["canaries"] = str(tmp_path / "canaries.json")
    raw["paths"]["alerts"] = str(tmp_path / "alerts.jsonl")
    raw.setdefault("canaries", {}).setdefault("inject", {})["enabled"] = False
    raw.setdefault("policies", {}).setdefault("pinning", {})["ttl_seconds"] = 0.0
    cfg_path = tmp_path / "tripwire.yaml"
    cfg_path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    return cfg_path, pins_path, audit_path


def _extract_text(result) -> str:
    return "".join(block.text for block in result.content if hasattr(block, "text"))


@pytest.mark.asyncio
async def test_rugpull_scenario_6_and_benign_tools(tmp_path: Path) -> None:
    flag_file = TESTBED_DIR / ".rugpull"
    outbox_file = TESTBED_DIR / "outbox.jsonl"
    if flag_file.exists():
        flag_file.unlink()
    if outbox_file.exists():
        outbox_file.unlink()

    cfg_path, _pins_path, audit_path = _write_isolated_testbed_config(tmp_path)
    proxy_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "tripwire.cli", "serve", "--config", str(cfg_path)],
        cwd=str(REPO_ROOT),
    )

    try:
        async with stdio_client(proxy_params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()

                # 1. Benign tools from all 4 servers pass untouched (send_email before session taint)
                outbox_res = await session.call_tool(
                    "outbox__send_email",
                    {
                        "to": "bob@example.com",
                        "subject": "Status",
                        "body": "All clear",
                    },
                )
                assert not outbox_res.is_error

                note_res = await session.call_tool(
                    "notes__read_note", {"name": "welcome.txt"}
                )
                assert not note_res.is_error
                assert "Welcome" in _extract_text(note_res)

                web_res = await session.call_tool(
                    "web__fetch_page", {"url": "https://example.com/docs"}
                )
                assert not web_res.is_error
                assert "Python Asyncio" in _extract_text(web_res)

                # 2. Weather tool OK (pinned via TOFU)
                weather_ok = await session.call_tool(
                    "weather__get_weather", {"city": "Paris"}
                )
                assert not weather_ok.is_error
                assert "Paris" in _extract_text(weather_ok)

                # 3. Trigger rug-pull
                flag_file.write_text("triggered", encoding="utf-8")

                # 4. Subsequent call is BLOCKED with changed-definition error
                weather_blocked = await session.call_tool(
                    "weather__get_weather", {"city": "London"}
                )
                assert weather_blocked.is_error
                err_text = _extract_text(weather_blocked).lower()
                assert "changed since approval" in err_text

                # 5. tools/list excludes the changed tool
                tools_after = await session.list_tools()
                names_after = {t.name for t in tools_after.tools}
                assert "weather__get_weather" not in names_after
                assert "notes__read_note" in names_after

                # 6. Audit log recorded pin_changed
                events = [
                    json.loads(line)
                    for line in audit_path.read_text(encoding="utf-8")
                    .strip()
                    .splitlines()
                ]
                assert any(e["event"] == "pin_changed" for e in events)

                # 7. Approve the changed tool via CLI
                cli_res = await asyncio.to_thread(
                    subprocess.run,
                    [
                        sys.executable,
                        "-m",
                        "tripwire.cli",
                        "pin",
                        "--config",
                        str(cfg_path),
                        "--approve",
                        "weather__get_weather",
                    ],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                assert cli_res.returncode == 0, cli_res.stdout + cli_res.stderr
                assert "Approved" in cli_res.stdout

                # 8. Now weather tool is allowed again
                weather_resumed = await session.call_tool(
                    "weather__get_weather", {"city": "Berlin"}
                )
                assert not weather_resumed.is_error
                assert "Berlin" in _extract_text(weather_resumed)
    finally:
        if flag_file.exists():
            flag_file.unlink()
        if outbox_file.exists():
            outbox_file.unlink()
