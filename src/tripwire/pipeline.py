"""Inspection pipeline hooks invoked before and after downstream tool calls."""

from dataclasses import dataclass, field
from typing import Any, Literal

import mcp.types as types

from tripwire.audit import AuditLogger
from tripwire.config import ToolConfig, TripwireConfig
from tripwire.registry import ToolRegistry


@dataclass
class PipelineDecision:
    """Result of evaluating pre_call security checks."""

    decision: Literal["ALLOW", "BLOCK", "SANITIZE"] = "ALLOW"
    reasons: list[str] = field(default_factory=list)
    error_message: str | None = None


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
    audit: AuditLogger | None = None
    registry: ToolRegistry | None = None
    live_tool: types.Tool | None = None


def _extract_result_text(result: types.CallToolResult) -> str:
    return "".join(
        block.text for block in result.content if hasattr(block, "text")
    )


async def pre_call(ctx: CallContext) -> PipelineDecision:
    """Hook executed before forwarding a tool call to a downstream server."""
    if (
        ctx.config.policies.enforce_tool_pinning
        and ctx.registry is not None
        and ctx.live_tool is not None
    ):
        status, _detail = ctx.registry.verify_tool(
            ctx.namespaced_tool, ctx.live_tool
        )
        if status == "changed":
            reason = "Tool definition changed since approval"
            if ctx.audit is not None:
                ctx.audit.log(
                    "tool_call",
                    server=ctx.server_name,
                    tool=ctx.tool_name,
                    decision="BLOCK",
                    reasons=[reason],
                    preview=ctx.arguments,
                )
            return PipelineDecision(
                decision="BLOCK",
                reasons=[reason],
                error_message=(
                    f"Blocked '{ctx.namespaced_tool}': tool definition changed since approval. "
                    f"Run 'tripwire pin --diff' and 'tripwire pin --approve {ctx.namespaced_tool}' "
                    "to inspect and re-approve."
                ),
            )
        if status == "unapproved":
            reason = "Tool is not approved under strict pinning policy"
            if ctx.audit is not None:
                ctx.audit.log(
                    "tool_call",
                    server=ctx.server_name,
                    tool=ctx.tool_name,
                    decision="BLOCK",
                    reasons=[reason],
                    preview=ctx.arguments,
                )
            return PipelineDecision(
                decision="BLOCK",
                reasons=[reason],
                error_message=(
                    f"Blocked '{ctx.namespaced_tool}': tool is not yet approved under strict "
                    f"pinning policy. Run 'tripwire pin --approve {ctx.namespaced_tool}'."
                ),
            )

    if ctx.audit is not None:
        ctx.audit.log(
            "tool_call",
            server=ctx.server_name,
            tool=ctx.tool_name,
            decision="ALLOW",
            reasons=[],
            preview=ctx.arguments,
        )
    return PipelineDecision(decision="ALLOW")


async def post_call(
    ctx: CallContext, result: types.CallToolResult
) -> types.CallToolResult:
    """Hook executed after receiving a tool result from a downstream server."""
    if ctx.audit is not None:
        ctx.audit.log(
            "tool_result",
            server=ctx.server_name,
            tool=ctx.tool_name,
            decision="ALLOW",
            reasons=[],
            preview=_extract_result_text(result),
        )
    return result
