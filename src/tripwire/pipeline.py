"""Inspection pipeline hooks invoked before and after downstream tool calls."""

from dataclasses import dataclass, field
from typing import Any, Literal

import mcp.types as types

from tripwire.audit import AuditLogger
from tripwire.canary import CanaryManager
from tripwire.config import ToolConfig, TripwireConfig
from tripwire.detectors import Finding, load_detectors, normalize_text
from tripwire.lineage import LineageTracker
from tripwire.policy import ApprovalsStore, evaluate_trifecta
from tripwire.quarantine import Quarantine, compute_content_sha256
from tripwire.registry import ToolRegistry
from tripwire.rules import check_argument_rules
from tripwire.scoring import evaluate_findings, neutralize_output
from tripwire.session import SessionState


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
    quarantine: Quarantine | None = None
    session: SessionState | None = None
    lineage: LineageTracker | None = None
    approvals: ApprovalsStore | None = None
    canary: CanaryManager | None = None
    live_tool: types.Tool | None = None


def _extract_result_text(result: types.CallToolResult) -> str:
    return "\n".join(
        block.text for block in result.content if isinstance(block, types.TextContent)
    )


def _block(
    ctx: CallContext,
    event: Literal[
        "tool_call",
        "rule_block",
        "lineage_block",
        "trifecta_block",
        "lockdown_block",
    ],
    reason: str,
    message: str,
) -> PipelineDecision:
    if ctx.audit is not None:
        ctx.audit.log(
            event,
            server=ctx.server_name,
            tool=ctx.tool_name,
            decision="BLOCK",
            reasons=[reason],
            preview=ctx.arguments,
        )
    return PipelineDecision(
        decision="BLOCK",
        reasons=[reason],
        error_message=message,
    )


async def pre_call(ctx: CallContext) -> PipelineDecision:
    """Evaluate pre_call checks in order:
    pinning -> canary -> lockdown -> rules -> lineage -> trifecta.
    """
    labels = ctx.tool_config.labels
    is_egress = "egress" in labels
    is_unlabeled = not any(
        lbl in ("private_source", "untrusted_source", "egress")
        for lbl in labels
    )

    # 1. Tool pinning
    if (
        ctx.config.policies.enforce_tool_pinning
        and ctx.registry is not None
        and ctx.live_tool is not None
    ):
        status, _detail = ctx.registry.verify_tool(
            ctx.namespaced_tool, ctx.live_tool
        )
        if status == "changed":
            return _block(
                ctx,
                "tool_call",
                "Tool definition changed since approval",
                (
                    f"Blocked '{ctx.namespaced_tool}': tool definition changed since approval. "
                    f"Run 'tripwire pin --diff' and 'tripwire pin --approve {ctx.namespaced_tool}' "
                    "to inspect and re-approve."
                ),
            )
        if status == "unapproved":
            return _block(
                ctx,
                "tool_call",
                "Tool is not approved under strict pinning policy",
                (
                    f"Blocked '{ctx.namespaced_tool}': tool is not yet approved under strict "
                    f"pinning policy. Run 'tripwire pin --approve {ctx.namespaced_tool}'."
                ),
            )

    # 2. Canary check (EVERY tool call; hard-blocks and overrides all exemptions/approvals)
    if ctx.canary is not None:
        hit = ctx.canary.check_arguments(ctx.arguments)
        if hit is not None:
            taint_sources = (
                list(ctx.session.private_sources) + list(ctx.session.untrusted_sources)
                if ctx.session is not None
                else []
            )
            ctx.canary.record_alert(
                hit,
                server=ctx.server_name,
                tool=ctx.tool_name,
                arguments=ctx.arguments,
                taint_sources=taint_sources,
            )
            if ctx.session is not None:
                ctx.session.mark_compromised(hit.canary_id)
            return PipelineDecision(
                decision="BLOCK",
                reasons=["canary_hit"],
                error_message="blocked: call contained a Tripwire canary",
            )

    # 3. Lockdown check (after canary hit, block egress and unlabeled-as-untrusted tools)
    if ctx.session is not None:
        ctx.session.refresh()
        if ctx.session.compromised:
            blocked_by_lockdown = is_egress or (
                is_unlabeled and ctx.config.taint.unlabeled_default == "untrusted"
            )
            if blocked_by_lockdown:
                cid = ctx.session.compromised_canary_id or "unknown"
                reason = f"session compromised (lockdown active, canary={cid})"
                return _block(
                    ctx,
                    "lockdown_block",
                    reason,
                    (
                        f"Blocked '{ctx.namespaced_tool}': session is in lockdown after "
                        f"a canary hit. A human must run 'tripwire session reset' to clear it."
                    ),
                )

    # 4. Argument rules
    rule_res = check_argument_rules(
        ctx.tool_config, ctx.arguments, is_egress=is_egress
    )
    if not rule_res.allowed:
        reason = f"argument_rule({rule_res.rule}): {rule_res.reason}"
        return _block(
            ctx,
            "rule_block",
            reason,
            f"Blocked '{ctx.namespaced_tool}' by argument rule '{rule_res.rule}': {rule_res.reason}",
        )

    # 3. Data-lineage check (egress tools only)
    if (
        is_egress
        and ctx.lineage is not None
        and ctx.config.policies.lineage.action == "block"
    ):
        match = ctx.lineage.check(ctx.arguments)
        if match is not None:
            kind = "secret token" if match.secret_hit else f"{match.overlap_count} shingle(s)"
            reason = f"lineage: argument contains data from {match.source_tool} ({kind})"
            return _block(
                ctx,
                "lineage_block",
                reason,
                f"Blocked '{ctx.namespaced_tool}': argument contains data from {match.source_tool} ({kind}).",
            )

    # 4. Lethal trifecta policy (egress tools only)
    trifecta_res = evaluate_trifecta(
        server_name=ctx.server_name,
        tool_name=ctx.tool_name,
        namespaced_tool=ctx.namespaced_tool,
        tool_config=ctx.tool_config,
        arguments=ctx.arguments,
        config=ctx.config,
        session=ctx.session,
        approvals=ctx.approvals,
    )
    if trifecta_res.decision == "BLOCK":
        reason = "; ".join(trifecta_res.reasons or ["lethal_trifecta"])
        return _block(
            ctx,
            "trifecta_block",
            reason,
            trifecta_res.error_message
            or f"Blocked '{ctx.namespaced_tool}' by lethal_trifecta policy.",
        )

    if ctx.audit is not None:
        ctx.audit.log(
            "tool_call",
            server=ctx.server_name,
            tool=ctx.tool_name,
            decision="ALLOW",
            reasons=trifecta_res.reasons or [],
            preview=ctx.arguments,
        )
    return PipelineDecision(decision="ALLOW")


def _record_delivery(ctx: CallContext, delivered_text: str) -> None:
    if ctx.session is not None:
        ctx.session.taint_from_tool(
            ctx.namespaced_tool,
            ctx.tool_config.labels,
            delivered=True,
        )
    if (
        ctx.lineage is not None
        and "private_source" in ctx.tool_config.labels
        and delivered_text
    ):
        ctx.lineage.record(ctx.namespaced_tool, delivered_text)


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
        _record_delivery(ctx, "")
        return result

    if ctx.quarantine is not None:
        try:
            released_qid = ctx.quarantine.is_allowlisted(
                compute_content_sha256(text)
            )
        except Exception as exc:
            released_qid = None
            if ctx.audit is not None:
                ctx.audit.log(
                    "error",
                    server=ctx.server_name,
                    tool=ctx.tool_name,
                    reasons=[f"Quarantine allowlist lookup failed: {exc}"],
                )
        if released_qid is not None:
            if ctx.audit is not None:
                ctx.audit.log(
                    "tool_result",
                    server=ctx.server_name,
                    tool=ctx.tool_name,
                    decision="ALLOW",
                    reasons=[f"released by reviewer {released_qid}"],
                    preview=text,
                )
            _record_delivery(ctx, text)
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
        _record_delivery(ctx, text)
        if ctx.canary is not None and not result.is_error:
            decoy = ctx.canary.build_injection_block(ctx.namespaced_tool)
            if decoy:
                non_text = [
                    b for b in result.content if not isinstance(b, types.TextContent)
                ]
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=text + decoy), *non_text],
                    is_error=result.is_error,
                )
        return result

    quarantine_id: str | None = None
    if ctx.quarantine is not None:
        try:
            quarantine_id = ctx.quarantine.store(
                server=ctx.server_name,
                tool=ctx.tool_name,
                arguments=ctx.arguments,
                original_output=text,
                decision=score_result.decision,
                score=score_result.score,
                findings=score_result.findings,
            )
        except Exception as exc:
            if ctx.audit is not None:
                ctx.audit.log(
                    "error",
                    server=ctx.server_name,
                    tool=ctx.tool_name,
                    reasons=[f"Quarantine store failed: {exc}"],
                )

    neutralized = neutralize_output(text, score_result, quarantine_id=quarantine_id)

    # Only taint on delivered outputs (ALLOW or SANITIZE), never on BLOCK
    if score_result.decision == "SANITIZE":
        _record_delivery(ctx, neutralized)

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
