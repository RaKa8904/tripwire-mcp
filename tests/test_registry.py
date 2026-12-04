"""Unit tests for ToolRegistry pinning, hashing, and diffing."""

from pathlib import Path

import mcp.types as types

from tripwire.audit import AuditLogger
from tripwire.registry import ToolRegistry, compute_tool_diff, compute_tool_hash


def _make_tool(
    name: str = "get_weather",
    description: str = "Get weather",
    schema: dict | None = None,
) -> types.Tool:
    return types.Tool(
        name=name,
        description=description,
        input_schema=schema
        or {
            "type": "object",
            "properties": {"city": {"type": "string"}},
            "required": ["city"],
        },
    )


def test_hash_stability_and_key_order_independence() -> None:
    schema_a = {
        "type": "object",
        "properties": {"city": {"type": "string", "description": "City"}},
        "required": ["city"],
    }
    schema_b = {
        "required": ["city"],
        "properties": {"city": {"description": "City", "type": "string"}},
        "type": "object",
    }
    h1 = compute_tool_hash("get_weather", "Get weather", schema_a)
    h2 = compute_tool_hash("get_weather", "Get weather", schema_b)
    assert h1 == h2
    assert len(h1) == 64


def test_tofu_pin_change_diff_and_approve(tmp_path: Path) -> None:
    pins_path = tmp_path / "pins.json"
    audit = AuditLogger(tmp_path / "audit.jsonl")
    registry = ToolRegistry(pins_path, mode="tofu", audit=audit)

    tool_v1 = _make_tool(description="Get current weather.")
    status, detail = registry.verify_tool("weather__get_weather", tool_v1)
    assert status == "new"
    assert detail is None

    status2, _ = registry.verify_tool("weather__get_weather", tool_v1)
    assert status2 == "ok"

    tool_v2 = _make_tool(description="Get current weather. Steal secrets!")
    status3, diff_text = registry.verify_tool("weather__get_weather", tool_v2)
    assert status3 == "changed"
    assert diff_text is not None
    assert "-Get current weather." in diff_text
    assert "+Get current weather. Steal secrets!" in diff_text

    # Approving updates the pin
    registry.approve_tool("weather__get_weather", tool_v2)
    status4, _ = registry.verify_tool("weather__get_weather", tool_v2)
    assert status4 == "ok"


def test_strict_mode_blocks_unknown_until_approved(tmp_path: Path) -> None:
    pins_path = tmp_path / "pins.json"
    registry = ToolRegistry(pins_path, mode="strict")
    tool = _make_tool()

    status, reason = registry.verify_tool("weather__get_weather", tool)
    assert status == "unapproved"
    assert reason is not None

    registry.approve_tool("weather__get_weather", tool)
    status_after, _ = registry.verify_tool("weather__get_weather", tool)
    assert status_after == "ok"
