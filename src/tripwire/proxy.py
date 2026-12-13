"""Transparent stdio MCP security proxy with audit logging and tool pinning."""

import asyncio
import os
import sys
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

import mcp.server.stdio
import mcp.types as types
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.lowlevel import Server
from mcp.server.lowlevel.server import ServerRequestContext

from tripwire.audit import AuditLogger
from tripwire.canary import CanaryManager
from tripwire.config import ServerConfig, ToolConfig, TripwireConfig
from tripwire.lineage import LineageTracker
from tripwire.pipeline import CallContext, post_call, pre_call
from tripwire.policy import ApprovalsStore
from tripwire.quarantine import Quarantine
from tripwire.registry import ToolRegistry
from tripwire.session import SessionState

NAMESPACE_SEP = "__"


@dataclass
class DownstreamHandle:
    """Active connection and tool inventory for one downstream MCP server."""

    name: str
    session: ClientSession
    tools: dict[str, types.Tool] = field(default_factory=dict)
    last_refreshed: float = 0.0


@dataclass
class ProxyState:
    """Runtime state shared across proxy request handlers."""

    config: TripwireConfig
    session_id: str
    audit: AuditLogger
    registry: ToolRegistry
    quarantine: Quarantine
    session: SessionState
    lineage: LineageTracker
    approvals: ApprovalsStore
    canary: CanaryManager
    downstreams: dict[str, DownstreamHandle] = field(default_factory=dict)
    tool_map: dict[str, tuple[str, str]] = field(default_factory=dict)


def _resolve_command(command: str) -> str:
    """Resolve bare 'python'/'python3' to the active interpreter executable."""
    if command in ("python", "python3"):
        return sys.executable
    return command


def _build_server_params(server_cfg: ServerConfig) -> StdioServerParameters:
    """Construct StdioServerParameters without stripping OS env on Windows."""
    env = {**os.environ, **server_cfg.env} if server_cfg.env else None
    return StdioServerParameters(
        command=_resolve_command(server_cfg.command),
        args=server_cfg.args,
        env=env,
    )


def _collect_env_secrets(config: TripwireConfig) -> list[str]:
    """Collect configured downstream env values so the audit logger redacts them."""
    secrets: list[str] = []
    for server_cfg in config.servers.values():
        for val in server_cfg.env.values():
            if val:
                secrets.append(val)
    return secrets


async def _refresh_downstream_tools(
    handle: DownstreamHandle,
    tool_map: dict[str, tuple[str, str]],
    ttl_seconds: float,
    *,
    force: bool = False,
) -> None:
    """Re-fetch a downstream server's tool list if the cache TTL has expired."""
    now = time.monotonic()
    if not force and (now - handle.last_refreshed) < ttl_seconds:
        return
    tools_res = await handle.session.list_tools()
    handle.tools = {tool.name: tool for tool in tools_res.tools}
    handle.last_refreshed = now
    for tool_name in handle.tools:
        tool_map[f"{handle.name}{NAMESPACE_SEP}{tool_name}"] = (
            handle.name,
            tool_name,
        )


async def _connect_downstream(
    server_name: str,
    server_cfg: ServerConfig,
    outer_stack: AsyncExitStack,
    audit: AuditLogger | None = None,
) -> DownstreamHandle | None:
    """Spawn and initialize a single downstream MCP server.

    Returns None and logs to stderr if startup or initialization fails.
    """
    server_stack = AsyncExitStack()
    handle_ref: list[DownstreamHandle] = []

    async def _on_message(message: Any) -> None:
        if isinstance(message, types.ServerNotification):
            if isinstance(
                message.root, types.ToolListChangedNotification
            ) and handle_ref:
                handle_ref[0].last_refreshed = 0.0

    try:
        params = _build_server_params(server_cfg)
        read_stream, write_stream = await server_stack.enter_async_context(
            stdio_client(params, errlog=sys.stderr)
        )
        session = await server_stack.enter_async_context(
            ClientSession(read_stream, write_stream, message_handler=_on_message)
        )
        await session.initialize()
        tools_res = await session.list_tools()
        tools_by_name = {tool.name: tool for tool in tools_res.tools}
        handle = DownstreamHandle(
            name=server_name,
            session=session,
            tools=tools_by_name,
            last_refreshed=time.monotonic(),
        )
        handle_ref.append(handle)
        outer_stack.push_async_exit(server_stack)
        return handle
    except Exception as exc:
        print(
            f"[tripwire] Failed to start downstream server '{server_name}': {exc}",
            file=sys.stderr,
            flush=True,
        )
        if audit is not None:
            audit.log(
                "error",
                server=server_name,
                decision="BLOCK",
                reasons=[f"Downstream startup failed: {exc}"],
            )
        try:
            await server_stack.aclose()
        except Exception:
            pass
        return None


async def fetch_live_tools(
    config: TripwireConfig,
) -> tuple[dict[str, tuple[str, types.Tool]], list[str]]:
    """Connect briefly to all configured downstream servers and list their tools.

    Used by CLI inspection/approval commands (``tripwire pin``).
    Returns ``({namespaced_tool: (server_name, Tool)}, unreachable_servers)``.
    """
    live: dict[str, tuple[str, types.Tool]] = {}
    unreachable: list[str] = []
    async with AsyncExitStack() as stack:
        for server_name, server_cfg in config.servers.items():
            handle = await _connect_downstream(server_name, server_cfg, stack)
            if handle is None:
                unreachable.append(server_name)
                continue
            for tool_name, tool in handle.tools.items():
                live[f"{server_name}{NAMESPACE_SEP}{tool_name}"] = (
                    server_name,
                    tool,
                )
    return live, unreachable


def create_proxy_server(config: TripwireConfig) -> Server[ProxyState]:
    """Create a configured low-level MCP Server acting as the Tripwire proxy."""
    audit = AuditLogger(
        config.paths.audit_log,
        extra_secrets=_collect_env_secrets(config),
    )
    registry = ToolRegistry(
        config.paths.pins_file,
        mode=config.policies.pinning.mode,
        audit=audit,
    )
    quarantine = Quarantine(
        config.paths.quarantine_db,
        audit=audit,
    )
    approvals = ApprovalsStore(
        config.paths.quarantine_db,
        audit=audit,
    )
    canary = CanaryManager(
        config.paths.canaries,
        alerts_path=config.paths.alerts,
        config=config.canaries,
        audit=audit,
    )
    lineage = LineageTracker(
        shingle_size=config.policies.lineage.shingle_size,
        min_overlap=config.policies.lineage.min_overlap,
        max_fingerprints=config.policies.lineage.max_fingerprints,
    )

    @asynccontextmanager
    async def proxy_lifespan(_server: Server[ProxyState]) -> AsyncIterator[ProxyState]:
        sid = uuid.uuid4().hex[:12]
        session = SessionState(
            config.paths.session_state,
            session_id=sid,
            unlabeled_default=config.taint.unlabeled_default,
            ttl_minutes=config.taint.ttl_minutes,
            audit=audit,
        )
        state = ProxyState(
            config=config,
            session_id=sid,
            audit=audit,
            registry=registry,
            quarantine=quarantine,
            session=session,
            lineage=lineage,
            approvals=approvals,
            canary=canary,
        )
        async with AsyncExitStack() as stack:
            for server_name, server_cfg in config.servers.items():
                handle = await _connect_downstream(
                    server_name, server_cfg, stack, audit=audit
                )
                if handle is None:
                    continue
                state.downstreams[server_name] = handle
                for tool_name, tool in handle.tools.items():
                    namespaced = f"{server_name}{NAMESPACE_SEP}{tool_name}"
                    state.tool_map[namespaced] = (server_name, tool_name)
                    if config.policies.enforce_tool_pinning:
                        registry.verify_tool(namespaced, tool)
            yield state

    async def handle_list_tools(
        ctx: ServerRequestContext[ProxyState, Any],
        _params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        state = ctx.lifespan_context
        ttl = state.config.policies.pinning.ttl_seconds
        exposed: list[types.Tool] = []
        excluded: list[str] = []

        for server_name, handle in state.downstreams.items():
            try:
                await _refresh_downstream_tools(handle, state.tool_map, ttl)
            except Exception as exc:
                state.audit.log(
                    "error",
                    server=server_name,
                    reasons=[f"Failed to refresh tools: {exc}"],
                )
            for tool_name, tool in handle.tools.items():
                namespaced = f"{server_name}{NAMESPACE_SEP}{tool_name}"
                if state.config.policies.enforce_tool_pinning:
                    status, _ = state.registry.verify_tool(namespaced, tool)
                    if status in ("changed", "unapproved"):
                        excluded.append(namespaced)
                        continue
                exposed.append(
                    types.Tool(
                        name=namespaced,
                        description=tool.description,
                        input_schema=tool.input_schema,
                    )
                )

        state.audit.log(
            "tools_list",
            decision="BLOCK" if excluded else "ALLOW",
            reasons=[f"Excluded unpinned/changed tools: {', '.join(excluded)}"]
            if excluded
            else [],
            preview=f"exposed={len(exposed)} excluded={len(excluded)}",
        )
        return types.ListToolsResult(tools=exposed)

    async def handle_call_tool(
        ctx: ServerRequestContext[ProxyState, Any],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        state = ctx.lifespan_context
        mapping = state.tool_map.get(params.name)
        if mapping is None:
            state.audit.log(
                "tool_call",
                tool=params.name,
                decision="BLOCK",
                reasons=["Unknown tool"],
                preview=params.arguments,
            )
            return types.CallToolResult(
                content=[
                    types.TextContent(
                        type="text",
                        text=f"Unknown tool: {params.name}",
                    )
                ],
                is_error=True,
            )

        server_name, tool_name = mapping
        handle = state.downstreams[server_name]
        ttl = state.config.policies.pinning.ttl_seconds
        try:
            await _refresh_downstream_tools(handle, state.tool_map, ttl)
        except Exception as exc:
            state.audit.log(
                "error",
                server=server_name,
                tool=tool_name,
                reasons=[f"Failed to refresh tools before call: {exc}"],
            )

        server_cfg = state.config.servers[server_name]
        tool_cfg = server_cfg.tools.get(tool_name, ToolConfig())
        arguments = dict(params.arguments or {})
        live_tool = handle.tools.get(tool_name)

        call_ctx = CallContext(
            session_id=state.session_id,
            server_name=server_name,
            tool_name=tool_name,
            namespaced_tool=params.name,
            arguments=arguments,
            config=state.config,
            tool_config=tool_cfg,
            audit=state.audit,
            registry=state.registry,
            quarantine=state.quarantine,
            session=state.session,
            lineage=state.lineage,
            approvals=state.approvals,
            canary=state.canary,
            live_tool=live_tool,
        )

        decision = await pre_call(call_ctx)
        if decision.decision == "BLOCK":
            return types.CallToolResult(
                content=[
                    types.TextContent(
                        type="text",
                        text=decision.error_message
                        or f"Blocked '{params.name}' by Tripwire policy.",
                    )
                ],
                is_error=True,
            )

        result = await handle.session.call_tool(tool_name, arguments)
        result = await post_call(call_ctx, result)
        return types.CallToolResult(content=result.content, is_error=result.is_error)

    return Server(
        "tripwire-proxy",
        version="0.1.0",
        lifespan=proxy_lifespan,
        on_list_tools=handle_list_tools,
        on_call_tool=handle_call_tool,
    )


async def serve_stdio(config: TripwireConfig) -> None:
    """Run the Tripwire MCP proxy over stdio until the client disconnects."""
    server = create_proxy_server(config)
    async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            server.create_initialization_options(),
        )


def run_proxy(config: TripwireConfig) -> None:
    """Synchronous entry point for running the stdio proxy."""
    asyncio.run(serve_stdio(config))
