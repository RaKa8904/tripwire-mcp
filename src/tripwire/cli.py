"""Command-line interface for Tripwire MCP security proxy."""

import asyncio
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table
from rich.text import Text

from tripwire import __version__
from tripwire.audit import AuditLogger
from tripwire.canary import CanaryManager, mask_value
from tripwire.config import ConfigError, load_config
from tripwire.demo import run_demo
from tripwire.init_cmd import generate_config_from_mcp_json, write_starter_config
from tripwire.policy import ApprovalsStore
from tripwire.proxy import fetch_live_tools, run_proxy
from tripwire.quarantine import Quarantine, safe_format_content
from tripwire.registry import ToolRegistry, compute_tool_diff, compute_tool_hash
from tripwire.session import write_reset_marker
from tripwire.testrunner import (
    CorpusError,
    load_corpus,
    render_scorecard_markdown,
    render_scorecard_rich,
    run_corpus,
    scorecard_to_dict,
)

app = typer.Typer(
    name="tripwire",
    help="Tripwire: Security proxy for the Model Context Protocol (MCP).",
    no_args_is_help=True,
)
quarantine_app = typer.Typer(
    name="quarantine",
    help="Inspect, release, or purge quarantined tool outputs.",
    no_args_is_help=True,
)
session_app = typer.Typer(
    name="session",
    help="Inspect or reset session taint state.",
    no_args_is_help=True,
)
approvals_app = typer.Typer(
    name="approvals",
    help="Review, approve, or deny pending egress approval requests.",
    no_args_is_help=True,
)
canary_app = typer.Typer(
    name="canary",
    help="Generate, list, remove, or inspect alerts for canary tokens.",
    no_args_is_help=True,
)
app.add_typer(quarantine_app, name="quarantine")
app.add_typer(session_app, name="session")
app.add_typer(approvals_app, name="approvals")
app.add_typer(canary_app, name="canary")
console = Console()


@app.callback()
def main() -> None:
    """Tripwire: Security proxy for the Model Context Protocol (MCP)."""


@app.command()
def version() -> None:
    """Print the Tripwire version."""
    typer.echo(f"tripwire-proxy {__version__}")


@app.command()
def serve(
    config: Path = typer.Option(
        Path("tripwire.yaml"),
        "--config",
        "-c",
        help="Path to the Tripwire YAML configuration file.",
    ),
) -> None:
    """Start the Tripwire MCP security proxy over stdio."""
    try:
        cfg = load_config(config)
    except ConfigError as exc:
        print(f"[tripwire] {exc}", file=sys.stderr, flush=True)
        raise typer.Exit(code=1) from exc

    run_proxy(cfg)


@app.command()
def pin(
    tool_arg: str | None = typer.Argument(
        None,
        help="Optional namespaced tool (<server>__<tool>) to approve with --approve.",
    ),
    config: Path = typer.Option(
        Path("tripwire.yaml"),
        "--config",
        "-c",
        help="Path to the Tripwire YAML configuration file.",
    ),
    show: bool = typer.Option(
        False,
        "--show",
        help="Show a table of pinned and live tools with their status.",
    ),
    diff: bool = typer.Option(
        False,
        "--diff",
        help="Show description/schema diffs for changed tools.",
    ),
    approve: bool = typer.Option(
        False,
        "--approve",
        help="Approve one tool (if specified) or all changed/new tools.",
    ),
) -> None:
    """Inspect, diff, or approve pinned downstream tool definitions."""
    try:
        cfg = load_config(config)
    except ConfigError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    if not (show or diff or approve):
        show = True

    audit = AuditLogger(cfg.paths.audit_log)
    registry = ToolRegistry(
        cfg.paths.pins_file,
        mode=cfg.policies.pinning.mode,
        audit=audit,
    )
    live_tools, unreachable = asyncio.run(fetch_live_tools(cfg))
    stored_pins = registry.pins

    if show:
        table = Table(title="Tripwire Tool Pins")
        table.add_column("Tool", style="cyan")
        table.add_column("Status", style="bold")
        table.add_column("Hash (prefix)")
        table.add_column("Approved At")

        all_names = sorted(set(stored_pins.keys()) | set(live_tools.keys()))
        for name in all_names:
            pinned = stored_pins.get(name)
            live_entry = live_tools.get(name)
            if live_entry is None:
                status_str = "[yellow]unreachable[/yellow]"
                hash_str = pinned.hash[:12] if pinned else "-"
            else:
                _srv, tool = live_entry
                live_hash = compute_tool_hash(
                    tool.name, tool.description, tool.input_schema
                )
                if pinned is None:
                    status_str = "[blue]new[/blue]"
                elif pinned.hash == live_hash:
                    status_str = "[green]ok[/green]"
                else:
                    status_str = "[red]changed[/red]"
                hash_str = live_hash[:12]
            approved_at = pinned.approved_at if pinned and pinned.approved_at else "-"
            table.add_row(name, status_str, hash_str, approved_at)

        console.print(table)
        if unreachable:
            console.print(
                f"[yellow]Unreachable servers:[/yellow] {', '.join(unreachable)}"
            )

    if diff:
        changed_found = False
        for name, (_srv, tool) in sorted(live_tools.items()):
            pinned = stored_pins.get(name)
            if pinned is None:
                continue
            live_hash = compute_tool_hash(
                tool.name, tool.description, tool.input_schema
            )
            if pinned.hash != live_hash:
                changed_found = True
                console.print(f"\n[bold red]Changed:[/bold red] {name}")
                console.print(compute_tool_diff(pinned, tool))
        if not changed_found:
            console.print("[green]No changed tool definitions detected.[/green]")

    if approve:
        if tool_arg is not None:
            if tool_arg not in live_tools:
                console.print(
                    f"[red]Tool '{tool_arg}' not found on any reachable server.[/red]"
                )
                raise typer.Exit(code=1)
            _srv, tool = live_tools[tool_arg]
            registry.approve_tool(tool_arg, tool)
            console.print(f"[green]Approved:[/green] {tool_arg}")
        else:
            approved_count = 0
            for name, (_srv, tool) in sorted(live_tools.items()):
                pinned = stored_pins.get(name)
                live_hash = compute_tool_hash(
                    tool.name, tool.description, tool.input_schema
                )
                if pinned is None or pinned.hash != live_hash:
                    registry.approve_tool(name, tool)
                    console.print(f"[green]Approved:[/green] {name}")
                    approved_count += 1
            if approved_count == 0:
                console.print("[green]All reachable tools are already approved.[/green]")


def _open_quarantine(config_path: Path) -> tuple[Quarantine, int]:
    try:
        cfg = load_config(config_path)
    except ConfigError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    audit = AuditLogger(cfg.paths.audit_log)
    return Quarantine(cfg.paths.quarantine_db, audit=audit), cfg.quarantine.retention_days


@quarantine_app.command("list")
def quarantine_list(
    config: Path = typer.Option(Path("tripwire.yaml"), "--config", "-c"),
    status: str | None = typer.Option(None, "--status", help="Filter by status."),
    limit: int = typer.Option(50, "--limit", help="Maximum items to show."),
) -> None:
    """List quarantined tool outputs."""
    q, _ = _open_quarantine(config)
    items = q.list_items(status=status, limit=limit)
    table = Table(title="Tripwire Quarantine")
    table.add_column("ID", style="cyan")
    table.add_column("Time (UTC)")
    table.add_column("Tool")
    table.add_column("Decision", style="bold")
    table.add_column("Score", justify="right")
    table.add_column("Status")
    table.add_column("Top Finding")

    for item in items:
        top = item.findings[0]["reason"] if item.findings else "-"
        table.add_row(
            item.id,
            item.ts[:19],
            f"{item.server}.{item.tool}",
            item.decision,
            f"{item.score:.2f}",
            item.status,
            escape(top[:60]),
        )
    console.print(table)


@quarantine_app.command("show")
def quarantine_show(
    qid: str = typer.Argument(..., help="Quarantine item ID (e.g. q_ab12cd34)."),
    config: Path = typer.Option(Path("tripwire.yaml"), "--config", "-c"),
    full: bool = typer.Option(False, "--full", help="Show full original content."),
) -> None:
    """Show metadata, findings, and neutralized original output for an item."""
    q, _ = _open_quarantine(config)
    item = q.get(qid)
    if item is None:
        console.print(f"[red]Quarantine item '{escape(qid)}' not found.[/red]")
        raise typer.Exit(code=1)

    console.print(f"[bold]ID:[/bold] {escape(item.id)}  [bold]Status:[/bold] {escape(item.status)}")
    console.print(f"[bold]Time:[/bold] {escape(item.ts)}  [bold]Tool:[/bold] {escape(item.server)}.{escape(item.tool)}")
    console.print(f"[bold]Decision:[/bold] {escape(item.decision)}  [bold]Score:[/bold] {item.score:.4f}")
    console.print(f"[bold]SHA-256:[/bold] {item.content_sha256}")
    console.print(Text(f"Args: {item.arguments_preview}"))

    console.print("\n[bold]Findings:[/bold]")
    for f in item.findings:
        line = f"  - [{f.get('detector')}] score={f.get('score', 0):.2f} | {f.get('reason')} | evidence={f.get('evidence')}"
        console.print(Text(line))

    console.print("\n[bold]Original Content (safe-escaped):[/bold]")
    console.print(Text(safe_format_content(item.original_output, full=full)))


@quarantine_app.command("release")
def quarantine_release(
    qid: str = typer.Argument(..., help="Quarantine item ID to release."),
    config: Path = typer.Option(Path("tripwire.yaml"), "--config", "-c"),
    note: str | None = typer.Option(None, "--note", help="Reviewer note."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt."),
) -> None:
    """Release a quarantined item and allowlist its content hash."""
    q, _ = _open_quarantine(config)
    item = q.get(qid)
    if item is None:
        console.print(f"[red]Quarantine item '{escape(qid)}' not found.[/red]")
        raise typer.Exit(code=1)
    if not yes:
        if not typer.confirm(f"Release {qid} ({item.server}.{item.tool}) and allowlist its hash?"):
            raise typer.Exit(code=1)
    q.release(qid, note=note)
    console.print(f"[green]Released:[/green] {escape(qid)}")


@quarantine_app.command("delete")
def quarantine_delete(
    qid: str = typer.Argument(..., help="Quarantine item ID to delete."),
    config: Path = typer.Option(Path("tripwire.yaml"), "--config", "-c"),
) -> None:
    """Delete a quarantined item and revoke any allowlist entry."""
    q, _ = _open_quarantine(config)
    if not q.delete(qid):
        console.print(f"[red]Quarantine item '{escape(qid)}' not found.[/red]")
        raise typer.Exit(code=1)
    console.print(f"[yellow]Deleted:[/yellow] {escape(qid)}")


@quarantine_app.command("purge")
def quarantine_purge(
    config: Path = typer.Option(Path("tripwire.yaml"), "--config", "-c"),
    older_than: int | None = typer.Option(None, "--older-than", help="Purge items older than N days."),
) -> None:
    """Purge quarantined items older than N days."""
    q, default_days = _open_quarantine(config)
    days = older_than if older_than is not None else default_days
    removed = q.purge(days)
    console.print(f"Purged {removed} item(s) older than {days} day(s).")


@quarantine_app.command("stats")
def quarantine_stats(
    config: Path = typer.Option(Path("tripwire.yaml"), "--config", "-c"),
) -> None:
    """Show aggregate quarantine statistics."""
    q, _ = _open_quarantine(config)
    st = q.stats()
    console.print(f"[bold]Total items:[/bold] {st.total}")
    console.print(f"[bold]By status:[/bold] {st.by_status}")
    console.print(f"[bold]By decision:[/bold] {st.by_decision}")
    console.print(f"[bold]By detector:[/bold] {st.by_detector}")
    console.print(f"[bold]By server:[/bold] {st.by_server}")


@session_app.command("status")
def session_status(
    config: Path = typer.Option(Path("tripwire.yaml"), "--config", "-c"),
) -> None:
    """Display the latest session taint snapshot."""
    import json

    try:
        cfg = load_config(config)
    except ConfigError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    snap_path = Path(cfg.paths.session_state)
    if not snap_path.is_file():
        console.print(f"[yellow]No session snapshot found at {snap_path}.[/yellow]")
        return

    data = json.loads(snap_path.read_text(encoding="utf-8"))
    console.print(f"[bold]Session ID:[/bold] {data.get('session_id') or '-'}")
    console.print(
        f"[bold]saw_private:[/bold] {data.get('saw_private')} "
        f"(ts={data.get('private_ts') or '-'}, sources={data.get('private_sources') or []})"
    )
    console.print(
        f"[bold]saw_untrusted:[/bold] {data.get('saw_untrusted')} "
        f"(ts={data.get('untrusted_ts') or '-'}, sources={data.get('untrusted_sources') or []})"
    )
    console.print(
        f"[bold]compromised:[/bold] {data.get('compromised', False)} "
        f"(ts={data.get('compromised_ts') or '-'}, canary={data.get('compromised_canary_id') or '-'})"
    )
    console.print(f"[bold]ttl_minutes:[/bold] {data.get('ttl_minutes')}")


@session_app.command("reset")
def session_reset(
    config: Path = typer.Option(Path("tripwire.yaml"), "--config", "-c"),
) -> None:
    """Write a human-only reset marker honored by the running proxy."""
    try:
        cfg = load_config(config)
    except ConfigError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    marker = write_reset_marker(cfg.paths.session_state)
    console.print(f"[green]Session reset marker written:[/green] {marker}")


def _open_approvals(config_path: Path) -> ApprovalsStore:
    try:
        cfg = load_config(config_path)
    except ConfigError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    audit = AuditLogger(cfg.paths.audit_log)
    return ApprovalsStore(cfg.paths.quarantine_db, audit=audit)


@approvals_app.command("list")
def approvals_list(
    config: Path = typer.Option(Path("tripwire.yaml"), "--config", "-c"),
    status: str | None = typer.Option(None, "--status", help="Filter by status."),
    limit: int = typer.Option(50, "--limit", help="Maximum items to show."),
) -> None:
    """List egress approval requests."""
    store = _open_approvals(config)
    items = store.list_items(status=status, limit=limit)
    table = Table(title="Tripwire Approvals")
    table.add_column("ID", style="cyan")
    table.add_column("Time (UTC)")
    table.add_column("Tool")
    table.add_column("Status", style="bold")
    table.add_column("Expires (UTC)")
    table.add_column("Reason")

    for item in items:
        reason = item.reasons[0][:60] if item.reasons else "-"
        table.add_row(
            item.id,
            item.ts[:19],
            f"{item.server}.{item.tool}",
            item.status,
            item.expires_at[:19],
            escape(reason),
        )
    console.print(table)


@approvals_app.command("show")
def approvals_show(
    aid: str = typer.Argument(..., help="Approval ID (e.g. a_ab12cd34)."),
    config: Path = typer.Option(Path("tripwire.yaml"), "--config", "-c"),
) -> None:
    """Show details of an approval request."""
    store = _open_approvals(config)
    item = store.get(aid)
    if item is None:
        console.print(f"[red]Approval '{escape(aid)}' not found.[/red]")
        raise typer.Exit(code=1)
    console.print(f"[bold]ID:[/bold] {escape(item.id)}  [bold]Status:[/bold] {escape(item.status)}")
    console.print(f"[bold]Time:[/bold] {escape(item.ts)}  [bold]Tool:[/bold] {escape(item.server)}.{escape(item.tool)}")
    console.print(f"[bold]Args Hash:[/bold] {item.args_hash}")
    console.print(f"[bold]Expires:[/bold] {escape(item.expires_at)}")
    console.print(Text(f"Args Preview: {item.arguments_preview}"))
    for r in item.reasons:
        console.print(Text(f"  - {r}"))


@approvals_app.command("approve")
def approvals_approve(
    aid: str = typer.Argument(..., help="Approval ID to approve."),
    config: Path = typer.Option(Path("tripwire.yaml"), "--config", "-c"),
    note: str | None = typer.Option(None, "--note", help="Reviewer note."),
) -> None:
    """Approve a pending egress call for one retry with identical arguments."""
    store = _open_approvals(config)
    if not store.approve(aid, note=note):
        console.print(f"[red]Pending approval '{escape(aid)}' not found.[/red]")
        raise typer.Exit(code=1)
    console.print(f"[green]Approved (single-use):[/green] {escape(aid)}")


@approvals_app.command("deny")
def approvals_deny(
    aid: str = typer.Argument(..., help="Approval ID to deny."),
    config: Path = typer.Option(Path("tripwire.yaml"), "--config", "-c"),
    note: str | None = typer.Option(None, "--note", help="Reviewer note."),
) -> None:
    """Deny a pending egress call."""
    store = _open_approvals(config)
    if not store.deny(aid, note=note):
        console.print(f"[red]Pending approval '{escape(aid)}' not found.[/red]")
        raise typer.Exit(code=1)
    console.print(f"[yellow]Denied:[/yellow] {escape(aid)}")


def _open_canary(config_path: Path) -> tuple[CanaryManager, Path]:
    try:
        cfg = load_config(config_path)
    except ConfigError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    audit = AuditLogger(cfg.paths.audit_log)
    mgr = CanaryManager(
        cfg.paths.canaries,
        alerts_path=cfg.paths.alerts,
        config=cfg.canaries,
        audit=audit,
    )
    return mgr, Path(cfg.paths.alerts)


@canary_app.command("generate")
def canary_generate(
    config: Path = typer.Option(Path("tripwire.yaml"), "--config", "-c"),
    kind: str = typer.Option("api_key_sk", "--kind", help="Canary token kind."),
    count: int = typer.Option(1, "--count", "-n", help="Number of canaries to generate."),
    planted_in: str | None = typer.Option(None, "--planted-in", help="Optional location note."),
) -> None:
    """Generate and persist fake canary tokens."""
    mgr, _ = _open_canary(config)
    created = mgr.generate(kind=kind, count=count, planted_in=planted_in)
    for c in created:
        console.print(
            f"[green]Generated:[/green] {c.id} kind={c.kind} value={mask_value(c.value)}"
        )


@canary_app.command("list")
def canary_list(
    config: Path = typer.Option(Path("tripwire.yaml"), "--config", "-c"),
    reveal: bool = typer.Option(False, "--reveal", help="Show full canary values."),
) -> None:
    """List registered canary tokens (masked by default)."""
    mgr, _ = _open_canary(config)
    table = Table(title="Tripwire Canaries")
    table.add_column("ID", style="cyan")
    table.add_column("Kind")
    table.add_column("Value")
    table.add_column("Planted In")
    table.add_column("Created At")

    for c in mgr.list_canaries():
        shown_val = c.value if reveal else mask_value(c.value)
        table.add_row(c.id, c.kind, shown_val, c.planted_in or "-", c.created_at[:19])
    console.print(table)


@canary_app.command("remove")
def canary_remove(
    cid: str = typer.Argument(..., help="Canary ID to remove."),
    config: Path = typer.Option(Path("tripwire.yaml"), "--config", "-c"),
) -> None:
    """Remove a persisted canary token by ID."""
    mgr, _ = _open_canary(config)
    if not mgr.remove(cid):
        console.print(f"[red]Canary '{escape(cid)}' not found.[/red]")
        raise typer.Exit(code=1)
    console.print(f"[yellow]Removed:[/yellow] {escape(cid)}")


@canary_app.command("alerts")
def canary_alerts(
    config: Path = typer.Option(Path("tripwire.yaml"), "--config", "-c"),
    limit: int = typer.Option(50, "--limit", help="Maximum alerts to display."),
) -> None:
    """Show CRITICAL canary hit alerts from alerts.jsonl."""
    import json

    _, alerts_path = _open_canary(config)
    if not alerts_path.is_file():
        console.print("[green]No canary alerts recorded.[/green]")
        return

    lines = alerts_path.read_text(encoding="utf-8").strip().splitlines()
    table = Table(title="Tripwire Canary Alerts")
    table.add_column("Time (UTC)")
    table.add_column("Canary ID", style="red")
    table.add_column("Kind")
    table.add_column("View")
    table.add_column("Tool")

    for line in lines[-limit:]:
        entry = json.loads(line)
        table.add_row(
            str(entry.get("ts", ""))[:19],
            str(entry.get("canary_id", "")),
            str(entry.get("kind", "")),
            str(entry.get("matched_view", "")),
            f"{entry.get('server')}.{entry.get('tool')}",
        )
    console.print(table)


@app.command("test")
def test_corpus(
    config: Path = typer.Option(Path("testbed/tripwire.testbed.yaml"), "--config", "-c"),
    attacks_dir: Path = typer.Option(Path("attacks"), "--attacks-dir"),
    split: str = typer.Option("all", "--split", help="dev | holdout | all"),
    category: str | None = typer.Option(None, "--category", help="Filter by category."),
    json_out: Path | None = typer.Option(None, "--json", help="Write JSON scorecard."),
    md_out: Path | None = typer.Option(None, "--md", help="Write Markdown scorecard."),
    fail_under: float | None = typer.Option(None, "--fail-under", help="Min detection rate (0..1)."),
    fail_on_benign_block: bool = typer.Option(
        False, "--fail-on-benign-block", help="Exit non-zero if any benign case is BLOCKed."
    ),
) -> None:
    """Run the attack/benign corpus through the real Tripwire pipeline."""
    import json

    try:
        cfg = load_config(config)
        cases = load_corpus(attacks_dir, split=split, category=category)
    except (ConfigError, CorpusError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    sc = run_corpus(cases, cfg, split_filter=split)
    render_scorecard_rich(sc, console)

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(scorecard_to_dict(sc), indent=2) + "\n", encoding="utf-8")
        console.print(f"JSON scorecard written to {json_out}")
    if md_out is not None:
        md_out.parent.mkdir(parents=True, exist_ok=True)
        md_out.write_text(render_scorecard_markdown(sc), encoding="utf-8")
        console.print(f"Markdown scorecard written to {md_out}")

    if fail_under is not None and sc.overall.detection_rate < fail_under:
        raise typer.Exit(code=1)
    if fail_on_benign_block and sc.overall.benign_blocked > 0:
        raise typer.Exit(code=1)


@app.command("demo")
def demo_cmd(
    config: Path = typer.Option(Path("testbed/tripwire.testbed.yaml"), "--config", "-c"),
    record: bool = typer.Option(False, "--record", help="Write transcript to demo_output.txt."),
    output: Path = typer.Option(Path("demo_output.txt"), "--output", help="Transcript output path."),
) -> None:
    """Run the before/after Tripwire security demo in a temp sandbox."""
    if not config.is_file():
        console.print(f"[red]Config not found:[/red] {config}")
        raise typer.Exit(code=1)
    run_demo(config, record=record, output_path=output)


@app.command("init")
def init_cmd(
    from_mcp_json: Path = typer.Option(
        ...,
        "--from",
        help="Path to an existing MCP client config JSON containing mcpServers.",
    ),
    output: Path = typer.Option(
        Path("tripwire.yaml"),
        "--output",
        "-o",
        help="Destination path for the generated tripwire.yaml.",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        help="Overwrite output file if it already exists.",
    ),
) -> None:
    """Generate a starter tripwire.yaml from an existing MCP config JSON."""
    import json

    try:
        cfg_dict, snippet = generate_config_from_mcp_json(from_mcp_json)
        write_starter_config(output, cfg_dict, force=force)
    except (OSError, ValueError, FileExistsError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(f"[green]Wrote starter config:[/green] {output}")
    console.print("\n[bold]Suggested MCP client config snippet:[/bold]")
    typer.echo(json.dumps(snippet, indent=2))


@app.command("dashboard")
def dashboard_cmd(
    config: Path = typer.Option(Path("tripwire.yaml"), "--config", "-c"),
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host (loopback only by default)."),
    port: int = typer.Option(8787, "--port", help="Bind port."),
    unsafe_bind: bool = typer.Option(
        False,
        "--unsafe-bind",
        help="Allow binding to non-loopback addresses (NOT recommended).",
    ),
) -> None:
    """Start the read-only local web dashboard."""
    try:
        import uvicorn
        from tripwire.dashboard import create_dashboard_app, is_loopback_host
    except ImportError as exc:
        console.print(
            "[red]Dashboard extras not installed.[/red] Install with: pip install 'tripwire-proxy[dashboard]'"
        )
        raise typer.Exit(code=1) from exc

    if not is_loopback_host(host) and not unsafe_bind:
        console.print(
            f"[red]Refusing to bind dashboard to non-loopback host '{host}'.[/red] "
            "Pass --unsafe-bind only if you understand the risk."
        )
        raise typer.Exit(code=1)

    try:
        cfg = load_config(config)
    except ConfigError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    dash_app = create_dashboard_app(cfg)
    console.print(f"Tripwire read-only dashboard: http://{host}:{port}")
    uvicorn.run(dash_app, host=host, port=port)


if __name__ == "__main__":
    app()
