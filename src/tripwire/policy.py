"""Lethal trifecta policy and human-in-the-loop single-use approval store."""

import hashlib
import json
import os
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

from tripwire.audit import AuditLogger, make_preview
from tripwire.config import ToolConfig, TripwireConfig
from tripwire.rules import matches_trifecta_exemption
from tripwire.session import SessionState


@dataclass(frozen=True)
class ApprovalItem:
    """A pending, approved, denied, used, or expired egress approval record."""

    id: str
    ts: str
    server: str
    tool: str
    args_hash: str
    arguments_preview: str
    reasons: list[str]
    status: str
    expires_at: str
    reviewed_at: str | None = None
    reviewer_note: str | None = None


@dataclass(frozen=True)
class PolicyDecision:
    """Result of evaluating the lethal trifecta policy."""

    decision: Literal["ALLOW", "BLOCK"]
    rule: str | None = None
    reasons: list[str] | None = None
    error_message: str | None = None
    approval_id: str | None = None


def compute_args_hash(arguments: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hash of tool arguments."""
    canonical = json.dumps(
        arguments,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ApprovalsStore:
    """SQLite store for single-use human approvals (no MCP tool exposed)."""

    def __init__(
        self,
        db_path: str | Path,
        audit: AuditLogger | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.audit = audit
        self._lock = threading.Lock()
        self._initialized = False

    def _connect(self) -> sqlite3.Connection:
        first_create = not self.db_path.exists()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        if first_create and os.name == "posix":
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass
        if not self._initialized:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS approvals (
                    id TEXT PRIMARY KEY,
                    ts TEXT NOT NULL,
                    server TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    args_hash TEXT NOT NULL,
                    arguments_preview TEXT NOT NULL,
                    reasons_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    expires_at TEXT NOT NULL,
                    reviewed_at TEXT,
                    reviewer_note TEXT
                );
                """
            )
            conn.commit()
            self._initialized = True
        return conn

    def _row_to_item(self, row: sqlite3.Row) -> ApprovalItem:
        return ApprovalItem(
            id=row["id"],
            ts=row["ts"],
            server=row["server"],
            tool=row["tool"],
            args_hash=row["args_hash"],
            arguments_preview=row["arguments_preview"],
            reasons=json.loads(row["reasons_json"]),
            status=row["status"],
            expires_at=row["expires_at"],
            reviewed_at=row["reviewed_at"],
            reviewer_note=row["reviewer_note"],
        )

    def create_or_find_pending(
        self,
        *,
        server: str,
        tool: str,
        arguments: dict[str, Any],
        reasons: list[str],
        ttl_minutes: float = 15.0,
    ) -> ApprovalItem:
        """Return an existing unexpired pending approval or create a new one."""
        args_hash = compute_args_hash(arguments)
        now_dt = datetime.now(timezone.utc)
        now_str = now_dt.isoformat()
        expires_str = (now_dt + timedelta(minutes=ttl_minutes)).isoformat()
        preview = make_preview(arguments, max_chars=200)

        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT * FROM approvals
                    WHERE server = ? AND tool = ? AND args_hash = ?
                      AND status = 'pending' AND expires_at > ?
                    ORDER BY ts DESC LIMIT 1
                    """,
                    (server, tool, args_hash, now_str),
                ).fetchone()
                if row is not None:
                    return self._row_to_item(row)

                aid = f"a_{uuid.uuid4().hex[:8]}"
                conn.execute(
                    """
                    INSERT INTO approvals (
                        id, ts, server, tool, args_hash, arguments_preview,
                        reasons_json, status, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                    """,
                    (
                        aid,
                        now_str,
                        server,
                        tool,
                        args_hash,
                        preview,
                        json.dumps(reasons, ensure_ascii=False),
                        expires_str,
                    ),
                )
                conn.commit()
                created = conn.execute(
                    "SELECT * FROM approvals WHERE id = ?", (aid,)
                ).fetchone()
                item = self._row_to_item(created)
            finally:
                conn.close()

        if self.audit is not None:
            self.audit.log(
                "approval_requested",
                server=server,
                tool=tool,
                decision="BLOCK",
                reasons=reasons,
                preview=f"id={item.id}",
            )
        return item

    def consume_approved(
        self,
        *,
        server: str,
        tool: str,
        arguments: dict[str, Any],
        now: datetime | None = None,
    ) -> ApprovalItem | None:
        """Atomically consume one matching unexpired approved item (single-use)."""
        args_hash = compute_args_hash(arguments)
        now_str = (now or datetime.now(timezone.utc)).isoformat()

        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT * FROM approvals
                    WHERE server = ? AND tool = ? AND args_hash = ?
                      AND status = 'approved'
                    ORDER BY reviewed_at DESC LIMIT 1
                    """,
                    (server, tool, args_hash),
                ).fetchone()
                if row is None:
                    return None
                if row["expires_at"] <= now_str:
                    conn.execute(
                        "UPDATE approvals SET status = 'expired' WHERE id = ?",
                        (row["id"],),
                    )
                    conn.commit()
                    return None
                conn.execute(
                    "UPDATE approvals SET status = 'used' WHERE id = ?",
                    (row["id"],),
                )
                conn.commit()
                item = self._row_to_item(row)
            finally:
                conn.close()

        if self.audit is not None:
            self.audit.log(
                "approval_used",
                server=server,
                tool=tool,
                decision="ALLOW",
                reasons=[f"Consumed single-use approval {item.id}"],
                preview=f"id={item.id}",
            )
        return item

    def get(self, aid: str) -> ApprovalItem | None:
        """Fetch an approval item by ID."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM approvals WHERE id = ?", (aid,)
                ).fetchone()
                return self._row_to_item(row) if row is not None else None
            finally:
                conn.close()

    def list_items(
        self, *, status: str | None = None, limit: int = 50
    ) -> list[ApprovalItem]:
        """List approval items ordered newest first."""
        with self._lock:
            conn = self._connect()
            try:
                if status:
                    rows = conn.execute(
                        "SELECT * FROM approvals WHERE status = ? ORDER BY ts DESC LIMIT ?",
                        (status, limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM approvals ORDER BY ts DESC LIMIT ?",
                        (limit,),
                    ).fetchall()
                return [self._row_to_item(r) for r in rows]
            finally:
                conn.close()

    def approve(self, aid: str, note: str | None = None) -> bool:
        """Approve a pending approval item for one retry with identical args."""
        now_str = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM approvals WHERE id = ?", (aid,)
                ).fetchone()
                if row is None or row["status"] != "pending":
                    return False
                conn.execute(
                    "UPDATE approvals SET status = 'approved', reviewed_at = ?, reviewer_note = ? WHERE id = ?",
                    (now_str, note, aid),
                )
                conn.commit()
            finally:
                conn.close()

        if self.audit is not None:
            self.audit.log(
                "approval_approved",
                server=row["server"],
                tool=row["tool"],
                decision="ALLOW",
                reasons=[f"Approved by human: {aid}"],
                preview=note or "",
            )
        return True

    def deny(self, aid: str, note: str | None = None) -> bool:
        """Deny a pending approval item."""
        now_str = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM approvals WHERE id = ?", (aid,)
                ).fetchone()
                if row is None or row["status"] != "pending":
                    return False
                conn.execute(
                    "UPDATE approvals SET status = 'denied', reviewed_at = ?, reviewer_note = ? WHERE id = ?",
                    (now_str, note, aid),
                )
                conn.commit()
            finally:
                conn.close()

        if self.audit is not None:
            self.audit.log(
                "approval_denied",
                server=row["server"],
                tool=row["tool"],
                decision="BLOCK",
                reasons=[f"Denied by human: {aid}"],
                preview=note or "",
            )
        return True


def evaluate_trifecta(
    *,
    server_name: str,
    tool_name: str,
    namespaced_tool: str,
    tool_config: ToolConfig,
    arguments: dict[str, Any],
    config: TripwireConfig,
    session: SessionState | None,
    approvals: ApprovalsStore | None,
) -> PolicyDecision:
    """Evaluate lethal trifecta policy for an egress tool call."""
    if "egress" not in tool_config.labels or session is None:
        return PolicyDecision(decision="ALLOW")

    session.refresh()
    if not (session.saw_private and session.saw_untrusted):
        return PolicyDecision(decision="ALLOW")

    if matches_trifecta_exemption(tool_config, arguments):
        return PolicyDecision(decision="ALLOW")

    action = config.policies.trifecta.action
    if action == "allow":
        return PolicyDecision(decision="ALLOW")

    priv = ", ".join(session.private_sources) or "private_source"
    untr = ", ".join(session.untrusted_sources) or "untrusted_source"
    reasons = [
        f"lethal_trifecta: session saw private data ({priv}) and untrusted data ({untr})"
    ]

    if action == "require_approval" and approvals is not None:
        consumed = approvals.consume_approved(
            server=server_name,
            tool=tool_name,
            arguments=arguments,
        )
        if consumed is not None:
            return PolicyDecision(
                decision="ALLOW",
                rule="lethal_trifecta_approved",
                reasons=[f"Allowed by single-use approval {consumed.id}"],
                approval_id=consumed.id,
            )

        pending = approvals.create_or_find_pending(
            server=server_name,
            tool=tool_name,
            arguments=arguments,
            reasons=reasons,
            ttl_minutes=config.policies.trifecta.approval_ttl_minutes,
        )
        return PolicyDecision(
            decision="BLOCK",
            rule="lethal_trifecta",
            reasons=reasons,
            approval_id=pending.id,
            error_message=(
                f"Blocked '{namespaced_tool}' by lethal_trifecta policy "
                f"(approval required, id={pending.id}). "
                f"Prior taint: private=[{priv}], untrusted=[{untr}]. "
                f"A human must approve via CLI: tripwire approvals approve {pending.id}"
            ),
        )

    return PolicyDecision(
        decision="BLOCK",
        rule="lethal_trifecta",
        reasons=reasons,
        error_message=(
            f"Blocked '{namespaced_tool}' by lethal_trifecta policy. "
            f"Prior taint: private=[{priv}], untrusted=[{untr}]."
        ),
    )
