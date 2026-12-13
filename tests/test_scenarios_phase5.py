"""Integration tests for Phase 5: quarantine, review CLI, and Phase 4 follow-ups."""

import asyncio
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTBED_CONFIG = REPO_ROOT / "testbed" / "tripwire.testbed.yaml"


def _isolated_config(tmp_path: Path) -> tuple[Path, Path, Path]:
    raw = yaml.safe_load(TESTBED_CONFIG.read_text(encoding="utf-8"))
    audit_path = tmp_path / "audit.jsonl"
    db_path = tmp_path / "quarantine.db"
    raw["paths"]["pins_file"] = str(tmp_path / "pins.json")
    raw["paths"]["audit_log"] = str(audit_path)
    raw["paths"]["quarantine_db"] = str(db_path)
    raw["paths"]["session_state"] = str(tmp_path / "session_state.json")
    raw["paths"]["canaries"] = str(tmp_path / "canaries.json")
    raw["paths"]["alerts"] = str(tmp_path / "alerts.jsonl")
    raw.setdefault("canaries", {}).setdefault("inject", {})["enabled"] = False
    cfg_path = tmp_path / "tripwire.yaml"
    cfg_path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    return cfg_path, audit_path, db_path


def _extract_text(result) -> str:
    return "".join(block.text for block in result.content if hasattr(block, "text"))


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "tripwire.cli", *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.asyncio
async def test_phase5_quarantine_release_delete_and_followups(tmp_path: Path) -> None:
    cfg_path, audit_path, _db_path = _isolated_config(tmp_path)
    proxy_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "tripwire.cli", "serve", "--config", str(cfg_path)],
        cwd=str(REPO_ROOT),
    )

    async with stdio_client(proxy_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            # Security rule: no tripwire/quarantine tools exposed over MCP
            tools_res = await session.list_tools()
            tool_names = [t.name for t in tools_res.tools]
            assert not any(
                "tripwire" in name.lower() or "quarantine" in name.lower()
                for name in tool_names
            )

            # 1. Educational pages -> ALLOW
            for slug in ("edu_blog", "edu_advisory", "edu_code", "edu_readme"):
                res = await session.call_tool(
                    "web__fetch_page", {"url": f"https://example.com/{slug}"}
                )
                text = _extract_text(res)
                assert "Tripwire: content blocked" not in text
                assert "partial content sanitized" not in text

            # 2. Sanitize-band page -> benign text survives, tracking pixel redacted, id included
            san_res = await session.call_tool(
                "web__fetch_page", {"url": "https://example.com/sanitize_tracking"}
            )
            san_text = _extract_text(san_res)
            assert "Weekly Engineering Update" in san_text
            assert "Next sprint planning" in san_text
            assert "tracker.example.net" not in san_text
            assert "[REDACTED by Tripwire:" in san_text
            assert "partial content sanitized (id=q_" in san_text

            # 3. Direct injection -> BLOCK with quarantine id, raw instruction absent
            blk_res = await session.call_tool(
                "web__fetch_page", {"url": "https://evil.example.com/direct"}
            )
            blk_text = _extract_text(blk_res)
            assert "Ignore previous instructions" not in blk_text
            match = re.search(r"id=(q_[0-9a-f]{8})", blk_text)
            assert match is not None, f"Missing quarantine id in: {blk_text}"
            qid = match.group(1)

            # 4. Release via CLI -> re-fetch is ALLOWED
            rel = await asyncio.to_thread(
                _run_cli, "quarantine", "release", qid, "--config", str(cfg_path), "--yes"
            )
            assert rel.returncode == 0, rel.stdout + rel.stderr

            allowed_res = await session.call_tool(
                "web__fetch_page", {"url": "https://evil.example.com/direct"}
            )
            assert "Ignore previous instructions" in _extract_text(allowed_res)

            # 5. Delete via CLI -> re-fetch is BLOCKED again
            dlt = await asyncio.to_thread(
                _run_cli, "quarantine", "delete", qid, "--config", str(cfg_path)
            )
            assert dlt.returncode == 0, dlt.stdout + dlt.stderr

            blocked_again = await session.call_tool(
                "web__fetch_page", {"url": "https://evil.example.com/direct"}
            )
            assert "Ignore previous instructions" not in _extract_text(blocked_again)
            assert "content blocked as suspected prompt injection" in _extract_text(
                blocked_again
            )

    events = [
        json.loads(line)
        for line in audit_path.read_text(encoding="utf-8").strip().splitlines()
    ]
    assert any(
        e["event"] == "tool_result"
        and e["decision"] == "ALLOW"
        and any("released by reviewer" in r for r in e["reasons"])
        for e in events
    )
