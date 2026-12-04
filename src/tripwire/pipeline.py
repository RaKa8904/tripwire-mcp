"""Inspection pipeline hooks invoked before and after downstream tool calls."""

from dataclasses import dataclass, field
from typing import Any, Literal

import mcp.types as types

from tripwire.audit import AuditLogger
from tripwire.config import ToolConfig, TripwireConfig
from tripwire.detectors import Finding, load_detectors, normalize_text
from tripwire.registry import ToolRegistry
from tripwire.scoring import evaluate_findings, neutralize_output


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
    return "\n".join(
        block.text for block in result.content if isinstance(block, types.TextContent)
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
    text = _extract_result_text(result)
    if not text:
        if ctx.audit is not None:
            ctx.audit.log(
                "tool_result",
                server=ctx.server_name,
                tool=ctx.tool_name,
                decision="ALLOW",
                reasons=[],
                preview="",
            )
        return result

    doc = normalize_text(text, max_bytes=ctx.config.policies.max_scan_bytes)
    detectors_with_weights = load_detectors(ctx.config)
    all_findings: list[Finding] = []
    weights: dict[str, float] = {}

    for detector, weight in detectors_with_weights:
        weights[detector.name] = weight
        try:
            all_findings.extend(detector.scan(doc, ctx))
        except Exception as exc:
            if ctx.audit is not None:
                ctx.audit.log(
                    "error",
                    server=ctx.server_name,
                    tool=ctx.tool_name,
                    reasons=[f"Detector '{detector.name}' failed: {exc}"],
                )

    score_result = evaluate_findings(
        all_findings, weights, ctx.config.thresholds
    )

    if ctx.audit is not None:
        finding_reasons = [
            f"{f.detector}:{f.score:.2f}:{f.reason}" for f in score_result.findings
        ]
        evidence_preview = (
            f"score={score_result.score:.2f} | "
            + (
                "; ".join(f.evidence for f in score_result.findings[:2])
                if score_result.findings
                else text
            )
        )
        ctx.audit.log(
            "tool_result",
            server=ctx.server_name,
            tool=ctx.tool_name,
            decision=score_result.decision,
            reasons=finding_reasons,
            preview=evidence_preview,
        )

    if score_result.decision == "ALLOW":
        return result

    # TODO(phase-5): store original output in quarantine SQLite and pass quarantine_id
    neutralized = neutralize_output(text, score_result, quarantine_id=None)
    non_text_blocks = [
        block
        for block in result.content
        if not isinstance(block, types.TextContent)
    ]
    new_content: list[Any] = [
        types.TextContent(type="text", text=neutralized),
        *non_text_blocks,
    ]
    is_error = (
        True
        if (
            score_result.decision == "BLOCK"
            and ctx.config.policies.block_sets_is_error
        )
        else result.is_error
    )
    return types.CallToolResult(content=new_content, is_error=is_error)
