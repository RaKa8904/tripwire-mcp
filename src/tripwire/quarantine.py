"""SQLite quarantine store and safe-display helpers."""

import hashlib
import json
import os
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from tripwire.audit import AuditLogger, make_preview
from tripwire.detectors.base import Finding


@dataclass(frozen=True)
class QuarantineItem:
    """A single quarantined tool output record."""

    id: str
    ts: str
    server: str
    tool: str
    arguments_preview: str
    original_output: str
    decision: str
    score: float
    findings: list[dict[str, Any]]
    content_sha256: str
    status: str
    reviewed_at: str | None = None
    reviewer_note: str | None = None


@dataclass(frozen=True)
class QuarantineStats:
    """Aggregate counts across quarantined items."""

    total: int
    by_status: dict[str, int]
    by_decision: dict[str, int]
    by_detector: dict[str, int]
    by_server: dict[str, int]


def compute_content_sha256(text: str) -> str:
    """Return hex SHA-256 of raw tool output text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def safe_format_content(
    text: str, *, full: bool = False, max_chars: int = 800
) -> str:
    """Neutralize control and invisible Unicode characters for safe CLI display."""
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        is_tag = 0xE0000 <= cp <= 0xE007F
        is_zw = cp in (
            0x200B,
            0x200C,
            0x200D,
            0x2060,
            0x2061,
            0x2062,
            0x2063,
            0x2064,
            0xFEFF,
        )
        is_bidi = (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069)
        is_ctrl = (cp < 0x20 and ch not in ("\n", "\t")) or cp == 0x7F
        if is_tag or is_zw or is_bidi or is_ctrl:
            out.append(f"<U+{cp:04X}>")
        else:
            out.append(ch)
    rendered = "".join(out)
    if not full and len(rendered) > max_chars:
        return rendered[:max_chars] + f"\n... [truncated {len(rendered) - max_chars} chars; pass --full to view all]"
    return rendered


class Quarantine:
    """Thread-safe SQLite store for quarantined tool outputs and allowlisted hashes."""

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
                CREATE TABLE IF NOT EXISTS quarantine_items (
                    id TEXT PRIMARY KEY,
                    ts TEXT NOT NULL,
                    server TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    arguments_preview TEXT NOT NULL,
                    original_output TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    score REAL NOT NULL,
                    findings_json TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'quarantined',
                    reviewed_at TEXT,
                    reviewer_note TEXT
                );
                CREATE TABLE IF NOT EXISTS allowlist (
                    content_sha256 TEXT PRIMARY KEY,
                    quarantine_id TEXT NOT NULL,
                    released_at TEXT NOT NULL,
                    note TEXT
                );
                """
            )
            conn.commit()
            self._initialized = True
        return conn

    def _row_to_item(self, row: sqlite3.Row) -> QuarantineItem:
        return QuarantineItem(
            id=row["id"],
            ts=row["ts"],
            server=row["server"],
            tool=row["tool"],
            arguments_preview=row["arguments_preview"],
            original_output=row["original_output"],
            decision=row["decision"],
            score=float(row["score"]),
            findings=json.loads(row["findings_json"]),
            content_sha256=row["content_sha256"],
            status=row["status"],
            reviewed_at=row["reviewed_at"],
            reviewer_note=row["reviewer_note"],
        )

    def store(
        self,
        *,
        server: str,
        tool: str,
        arguments: dict[str, Any],
        original_output: str,
        decision: str,
        score: float,
        findings: list[Finding],
    ) -> str:
        """Persist a quarantined output and return its generated ID."""
        qid = f"q_{uuid.uuid4().hex[:8]}"
        ts = datetime.now(timezone.utc).isoformat()
        args_preview = make_preview(arguments, max_chars=200)
        findings_payload = [
            {
                "detector": f.detector,
                "score": f.score,
                "reason": f.reason,
                "evidence": f.evidence,
            }
            for f in findings
        ]
        sha = compute_content_sha256(original_output)

        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO quarantine_items (
                        id, ts, server, tool, arguments_preview,
                        original_output, decision, score, findings_json,
                        content_sha256, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'quarantined')
                    """,
                    (
                        qid,
                        ts,
                        server,
                        tool,
                        args_preview,
                        original_output,
                        decision,
                        score,
                        json.dumps(findings_payload, ensure_ascii=False),
                        sha,
                    ),
                )
                conn.commit()
            finally:
                conn.close()

        if self.audit is not None:
            self.audit.log(
                "quarantine",
                server=server,
                tool=tool,
                decision=decision if decision in ("BLOCK", "SANITIZE") else "BLOCK",
                reasons=[f"Quarantined as {qid}"],
                preview=f"id={qid} score={score:.2f}",
            )
        return qid

    def get(self, qid: str) -> QuarantineItem | None:
        """Fetch a single quarantine item by ID."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM quarantine_items WHERE id = ?",
                    (qid,),
                ).fetchone()
                return self._row_to_item(row) if row is not None else None
            finally:
                conn.close()

    def list_items(
        self, *, status: str | None = None, limit: int = 50
    ) -> list[QuarantineItem]:
        """List quarantine items ordered newest first."""
        with self._lock:
            conn = self._connect()
            try:
                if status:
                    rows = conn.execute(
                        "SELECT * FROM quarantine_items WHERE status = ? ORDER BY ts DESC LIMIT ?",
                        (status, limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM quarantine_items ORDER BY ts DESC LIMIT ?",
                        (limit,),
                    ).fetchall()
                return [self._row_to_item(r) for r in rows]
            finally:
                conn.close()

    def is_allowlisted(self, content_sha256: str) -> str | None:
        """Return releasing quarantine ID if this content hash is allowlisted."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT quarantine_id FROM allowlist WHERE content_sha256 = ?",
                    (content_sha256,),
                ).fetchone()
                return str(row["quarantine_id"]) if row is not None else None
            finally:
                conn.close()

    def release(self, qid: str, note: str | None = None) -> bool:
        """Mark an item released and allowlist its content SHA-256."""
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM quarantine_items WHERE id = ?",
                    (qid,),
                ).fetchone()
                if row is None:
                    return False
                conn.execute(
                    "UPDATE quarantine_items SET status = 'released', reviewed_at = ?, reviewer_note = ? WHERE id = ?",
                    (now, note, qid),
                )
                conn.execute(
                    """
                    INSERT OR REPLACE INTO allowlist (content_sha256, quarantine_id, released_at, note)
                    VALUES (?, ?, ?, ?)
                    """,
                    (row["content_sha256"], qid, now, note),
                )
                conn.commit()
            finally:
                conn.close()

        if self.audit is not None:
            self.audit.log(
                "quarantine_release",
                server=row["server"],
                tool=row["tool"],
                decision="ALLOW",
                reasons=[f"Released by reviewer: {qid}"],
                preview=note or "",
            )
        return True

    def delete(self, qid: str) -> bool:
        """Mark an item deleted and remove any allowlist entry for its hash."""
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM quarantine_items WHERE id = ?",
                    (qid,),
                ).fetchone()
                if row is None:
                    return False
                conn.execute(
                    "UPDATE quarantine_items SET status = 'deleted', reviewed_at = ? WHERE id = ?",
                    (now, qid),
                )
                conn.execute(
                    "DELETE FROM allowlist WHERE quarantine_id = ?",
                    (qid,),
                )
                conn.commit()
            finally:
                conn.close()

        if self.audit is not None:
            self.audit.log(
                "quarantine_delete",
                server=row["server"],
                tool=row["tool"],
                decision="BLOCK",
                reasons=[f"Deleted quarantine item: {qid}"],
            )
        return True

    def purge(self, older_than_days: int) -> int:
        """Delete quarantine items older than older_than_days. Returns count removed."""
        cutoff = (
            datetime.now(timezone.utc) - timedelta(days=older_than_days)
        ).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT id FROM quarantine_items WHERE ts < ?",
                    (cutoff,),
                ).fetchall()
                ids = [r["id"] for r in rows]
                if ids:
                    placeholders = ",".join("?" for _ in ids)
                    conn.execute(
                        f"DELETE FROM allowlist WHERE quarantine_id IN ({placeholders})",
                        ids,
                    )
                    conn.execute(
                        f"DELETE FROM quarantine_items WHERE id IN ({placeholders})",
                        ids,
                    )
                    conn.commit()
            finally:
                conn.close()

        if self.audit is not None and ids:
            self.audit.log(
                "quarantine_purge",
                decision="ALLOW",
                reasons=[f"Purged {len(ids)} items older than {older_than_days}d"],
            )
        return len(ids)

    def stats(self) -> QuarantineStats:
        """Compute summary counts by status, decision, detector, and server."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT * FROM quarantine_items").fetchall()
            finally:
                conn.close()

        by_status: dict[str, int] = {}
        by_decision: dict[str, int] = {}
        by_detector: dict[str, int] = {}
        by_server: dict[str, int] = {}

        for r in rows:
            by_status[r["status"]] = by_status.get(r["status"], 0) + 1
            by_decision[r["decision"]] = by_decision.get(r["decision"], 0) + 1
            by_server[r["server"]] = by_server.get(r["server"], 0) + 1
            for f in json.loads(r["findings_json"]):
                det = f.get("detector", "unknown")
                by_detector[det] = by_detector.get(det, 0) + 1

        return QuarantineStats(
            total=len(rows),
            by_status=by_status,
            by_decision=by_decision,
            by_detector=by_detector,
            by_server=by_server,
        )
