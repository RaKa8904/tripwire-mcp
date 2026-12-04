"""Inspection pipeline hooks invoked before and after downstream tool calls."""

from dataclasses import dataclass, field
from typing import Any

import mcp.types as types

from tripwire.config import ToolConfig, TripwireConfig


@dataclass
class CallContext:
    """Context passed to pre_call and post_call pipeline hooks."""

    session_id: str
    server_name: str
    tool_name: str
    namespaced_tool: str
    arguments: dict[str, Any]
    config: TripwireConfig
    tool_config: ToolConfig = field(default_factory=ToolConfig)


async def pre_call(ctx: CallContext) -> None:
    """Hook executed before forwarding a tool call to a downstream server.

    Phase 2: no-op placeholder for pinning, taint, canary, and argument checks.
    """
    _ = ctx


async def post_call(
    ctx: CallContext, result: types.CallToolResult
) -> types.CallToolResult:
    """Hook executed after receiving a tool result from a downstream server.

    Phase 2: pass-through placeholder for detectors and quarantine.
    """
    _ = ctx
    return result
