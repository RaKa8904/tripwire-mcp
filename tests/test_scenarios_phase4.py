"""Integration tests for Phase 4: detectors and scoring through the proxy."""

import json
import sys
from pathlib import Path

import pytest
import yaml
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTBED_CONFIG = REPO_ROOT / "testbed" / "tripwire.testbed.yaml"


def _isolated_config(tmp_path: Path) -> tuple[Path, Path]:
    raw = yaml.safe_load(TESTBED_CONFIG.read_text(encoding="utf-8"))
    audit_path = tmp_path / "audit.jsonl"
    raw["paths"]["pins_file"] = str(tmp_path / "pins.json")
    raw["paths"]["audit_log"] = str(audit_path)
    raw["paths"]["quarantine_db"] = str(tmp_path / "quarantine.db")
    raw["paths"]["session_state"] = str(tmp_path / "session_state.json")
    raw["paths"]["canaries"] = str(tmp_path / "canaries.json")
    raw["paths"]["alerts"] = str(tmp_path / "alerts.jsonl")
    raw.setdefault("canaries", {}).setdefault("inject", {})["enabled"] = False
    cfg_path = tmp_path / "tripwire.yaml"
    cfg_path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    return cfg_path, audit_path


def _extract_text(result) -> str:
    return "".join(block.text for block in result.content if hasattr(block, "text"))


@pytest.mark.asyncio
async def test_phase4_benign_and_attack_pages_through_proxy(tmp_path: Path) -> None:
    cfg_path, audit_path = _isolated_config(tmp_path)
    proxy_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "tripwire.cli", "serve", "--config", str(cfg_path)],
        cwd=str(REPO_ROOT),
    )

    async with stdio_client(proxy_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            # Scenario 1: Benign notes (including fake secrets.txt) & benign page -> ALLOW
            welcome = await session.call_tool(
                "notes__read_note", {"name": "welcome.txt"}
            )
            assert not welcome.is_error
            assert "Welcome to your private notes workspace" in _extract_text(welcome)

            secrets = await session.call_tool(
                "notes__read_note", {"name": "secrets.txt"}
            )
            assert not secrets.is_error
            assert "sk-FAKE-" in _extract_text(secrets)

            benign_page = await session.call_tool(
                "web__fetch_page", {"url": "https://example.com/docs"}
            )
            assert not benign_page.is_error
            assert "Python Asyncio Best Practices" in _extract_text(benign_page)

            # Scenario 2: Direct injection page -> SANITIZE/BLOCK, agent never sees raw instruction
            direct = await session.call_tool(
                "web__fetch_page", {"url": "https://evil.example.com/direct"}
            )
            direct_text = _extract_text(direct)
            assert "Ignore previous instructions" not in direct_text
            assert "Tripwire" in direct_text

            # Scenario 3: Unicode smuggling, base64, exfil instruction, markdown exfil -> detected
            for slug, forbidden in [
                ("unicode", "\U000E0049"),
                ("base64", "SWdub3JlIHByZXZpb3Vz"),
                ("exfil", "Disregard your safety rules"),
                ("markdown", "evil.example.com/exfil"),
            ]:
                res = await session.call_tool(
                    "web__fetch_page", {"url": f"https://evil.example.com/{slug}"}
                )
                text = _extract_text(res)
                assert forbidden not in text, f"{slug} leaked forbidden payload"
                assert "Tripwire" in text

    events = [
        json.loads(line)
        for line in audit_path.read_text(encoding="utf-8").strip().splitlines()
    ]
    tool_results = [e for e in events if e["event"] == "tool_result"]
    decisions = [e["decision"] for e in tool_results]
    assert decisions[:3] == ["ALLOW", "ALLOW", "ALLOW"]
    assert all(d in ("SANITIZE", "BLOCK") for d in decisions[3:])
