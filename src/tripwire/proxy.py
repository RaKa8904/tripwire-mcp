"""Transparent stdio MCP security proxy."""

import asyncio
import os
import sys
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

from tripwire.config import ServerConfig, ToolConfig, TripwireConfig
from tripwire.pipeline import CallContext, post_call, pre_call

NAMESPACE_SEP = "__"


@dataclass
class DownstreamHandle:
    """Active connection and tool inventory for one downstream MCP server."""

    name: str
    session: ClientSession
    tools: dict[str, types.Tool] = field(default_factory=dict)


@dataclass
class ProxyState:
    """Runtime state shared across proxy request handlers."""

    config: TripwireConfig
    session_id: str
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


async def _connect_downstream(
    server_name: str,
    server_cfg: ServerConfig,
    outer_stack: AsyncExitStack,
) -> DownstreamHandle | None:
    """Spawn and initialize a single downstream MCP server.

    Returns None and logs to stderr if startup or initialization fails.
    """
    server_stack = AsyncExitStack()
    try:
        params = _build_server_params(server_cfg)
        read_stream, write_stream = await server_stack.enter_async_context(
            stdio_client(params, errlog=sys.stderr)
        )
        session = await server_stack.enter_async_context(
            ClientSession(read_stream, write_stream)
        )
        await session.initialize()
        tools_res = await session.list_tools()
        tools_by_name = {tool.name: tool for tool in tools_res.tools}
        outer_stack.push_async_exit(server_stack)
        return DownstreamHandle(
            name=server_name,
            session=session,
            tools=tools_by_name,
        )
    except Exception as exc:
        print(
            f"[tripwire] Failed to start downstream server '{server_name}': {exc}",
            file=sys.stderr,
            flush=True,
        )
        try:
            await server_stack.aclose()
        except Exception:
            pass
        return None


def create_proxy_server(config: TripwireConfig) -> Server[ProxyState]:
    """Create a configured low-level MCP Server acting as the Tripwire proxy."""

    @asynccontextmanager
    async def proxy_lifespan(_server: Server[ProxyState]) -> AsyncIterator[ProxyState]:
        state = ProxyState(config=config, session_id=uuid.uuid4().hex[:12])
        async with AsyncExitStack() as stack:
            for server_name, server_cfg in config.servers.items():
                handle = await _connect_downstream(server_name, server_cfg, stack)
                if handle is None:
                    continue
                state.downstreams[server_name] = handle
                for tool_name in handle.tools:
                    namespaced = f"{server_name}{NAMESPACE_SEP}{tool_name}"
                    state.tool_map[namespaced] = (server_name, tool_name)
            yield state

    async def handle_list_tools(
        ctx: ServerRequestContext[ProxyState, Any],
        _params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        state = ctx.lifespan_context
        exposed: list[types.Tool] = []
        for server_name, handle in state.downstreams.items():
            for tool_name, tool in handle.tools.items():
                exposed.append(
                    types.Tool(
                        name=f"{server_name}{NAMESPACE_SEP}{tool_name}",
                        description=tool.description,
                        input_schema=tool.input_schema,
                    )
                )
        return types.ListToolsResult(tools=exposed)

    async def handle_call_tool(
        ctx: ServerRequestContext[ProxyState, Any],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        state = ctx.lifespan_context
        mapping = state.tool_map.get(params.name)
        if mapping is None:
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
        server_cfg = state.config.servers[server_name]
        tool_cfg = server_cfg.tools.get(tool_name, ToolConfig())
        arguments = dict(params.arguments or {})

        call_ctx = CallContext(
            session_id=state.session_id,
            server_name=server_name,
            tool_name=tool_name,
            namespaced_tool=params.name,
            arguments=arguments,
            config=state.config,
            tool_config=tool_cfg,
        )

        await pre_call(call_ctx)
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
