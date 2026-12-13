"""Per-session taint tracking for lethal trifecta enforcement."""

import json
import sys
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

from tripwire.audit import AuditLogger


@dataclass
class TaintEvent:
    """Record of a single taint flag update."""

    ts: str
    label: str
    tool: str
    detail: str


def _parse_ts(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts)
    except ValueError:
        return None


def reset_marker_path(snapshot_path: str | Path) -> Path:
    """Return the path of the human-only reset marker file."""
    p = Path(snapshot_path)
    return p.with_suffix(p.suffix + ".reset")


def write_reset_marker(snapshot_path: str | Path) -> Path:
    """Write a human-only reset marker honored by the running proxy."""
    marker = reset_marker_path(snapshot_path)
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(datetime.now(timezone.utc).isoformat() + "\n", encoding="utf-8")
    return marker


class SessionState:
    """Tracks taint flags for one stdio proxy session.

    The agent has no MCP tool to inspect or reset this state; only the
    human CLI can write the reset marker file.
    """

    def __init__(
        self,
        snapshot_path: str | Path | None = None,
        *,
        session_id: str = "",
        unlabeled_default: Literal["untrusted", "ignore"] = "untrusted",
        ttl_minutes: float | None = None,
        audit: AuditLogger | None = None,
    ) -> None:
        self.snapshot_path = Path(snapshot_path) if snapshot_path else None
        self.session_id = session_id
        self.unlabeled_default = unlabeled_default
        self.ttl_minutes = ttl_minutes
        self.audit = audit
        self._lock = threading.Lock()
        self._warned_unlabeled: set[str] = set()

        self.saw_private: bool = False
        self.saw_untrusted: bool = False
        self.private_ts: str | None = None
        self.untrusted_ts: str | None = None
        self.private_sources: list[str] = []
        self.untrusted_sources: list[str] = []
        self.compromised: bool = False
        self.compromised_ts: str | None = None
        self.compromised_canary_id: str | None = None
        self.events: list[TaintEvent] = []

        if self.snapshot_path is not None:
            self._load_persisted_lockdown_locked()
            self._persist_locked()

    def _load_persisted_lockdown_locked(self) -> None:
        if self.snapshot_path is None or not self.snapshot_path.is_file():
            return
        try:
            data = json.loads(self.snapshot_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if data.get("compromised"):
            self.compromised = True
            self.compromised_ts = data.get("compromised_ts")
            self.compromised_canary_id = data.get("compromised_canary_id")

    def mark_compromised(self, canary_id: str) -> None:
        """Enter persistent lockdown after a canary exfiltration hit."""
        ts_str = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self.compromised = True
            self.compromised_ts = ts_str
            self.compromised_canary_id = canary_id
            self.events.append(
                TaintEvent(
                    ts=ts_str,
                    label="compromised",
                    tool=canary_id,
                    detail="Lockdown activated after canary_hit",
                )
            )
            self._persist_locked()

    def _clear_locked(self) -> None:
        self.saw_private = False
        self.saw_untrusted = False
        self.private_ts = None
        self.untrusted_ts = None
        self.private_sources = []
        self.untrusted_sources = []
        self.compromised = False
        self.compromised_ts = None
        self.compromised_canary_id = None
        self.events = []

    def _check_reset_marker_locked(self) -> None:
        if self.snapshot_path is None:
            return
        marker = reset_marker_path(self.snapshot_path)
        if marker.is_file():
            try:
                marker.unlink()
            except OSError:
                pass
            self._clear_locked()
            self._persist_locked()
            if self.audit is not None:
                self.audit.log(
                    "session_reset",
                    decision="ALLOW",
                    reasons=["Human-initiated session reset marker honored"],
                )

    def _apply_decay_locked(self, now: datetime | None = None) -> None:
        if self.ttl_minutes is None:
            return
        current = now or datetime.now(timezone.utc)
        cutoff = current - timedelta(minutes=self.ttl_minutes)
        changed = False

        if self.saw_private:
            ts = _parse_ts(self.private_ts)
            if ts is not None and ts < cutoff:
                self.saw_private = False
                self.private_ts = None
                self.private_sources = []
                changed = True

        if self.saw_untrusted:
            ts = _parse_ts(self.untrusted_ts)
            if ts is not None and ts < cutoff:
                self.saw_untrusted = False
                self.untrusted_ts = None
                self.untrusted_sources = []
                changed = True

        if changed:
            self._persist_locked()

    def refresh(self, now: datetime | None = None) -> None:
        """Check for a human reset marker and apply optional TTL decay."""
        with self._lock:
            self._check_reset_marker_locked()
            self._apply_decay_locked(now=now)

    def taint_from_tool(
        self,
        tool_name: str,
        labels: list[str],
        *,
        delivered: bool,
        now: datetime | None = None,
    ) -> None:
        """Update session taint after a tool call completes.

        Only taints when ``delivered`` is True (ALLOW or SANITIZE). BLOCKed
        outputs only return a placeholder to the agent, so they do not taint.
        """
        if not delivered:
            return

        effective_labels = list(labels)
        is_unlabeled = not any(
            lbl in ("private_source", "untrusted_source", "egress")
            for lbl in effective_labels
        )
        if is_unlabeled:
            if tool_name not in self._warned_unlabeled:
                self._warned_unlabeled.add(tool_name)
                print(
                    f"[tripwire] Warning: tool '{tool_name}' has no security label; "
                    f"applying unlabeled_default='{self.unlabeled_default}'.",
                    file=sys.stderr,
                    flush=True,
                )
            if self.unlabeled_default == "untrusted":
                effective_labels.append("untrusted_source")

        current_dt = now or datetime.now(timezone.utc)
        ts_str = current_dt.isoformat()
        updated = False

        with self._lock:
            self._check_reset_marker_locked()
            self._apply_decay_locked(now=current_dt)

            if "private_source" in effective_labels:
                self.saw_private = True
                self.private_ts = ts_str
                if tool_name not in self.private_sources:
                    self.private_sources.append(tool_name)
                self.events.append(
                    TaintEvent(
                        ts=ts_str,
                        label="private_source",
                        tool=tool_name,
                        detail="Delivered private_source output",
                    )
                )
                updated = True

            if "untrusted_source" in effective_labels:
                self.saw_untrusted = True
                self.untrusted_ts = ts_str
                if tool_name not in self.untrusted_sources:
                    self.untrusted_sources.append(tool_name)
                detail = (
                    "Delivered unlabeled tool output (default=untrusted)"
                    if is_unlabeled
                    else "Delivered untrusted_source output"
                )
                self.events.append(
                    TaintEvent(
                        ts=ts_str,
                        label="untrusted_source",
                        tool=tool_name,
                        detail=detail,
                    )
                )
                updated = True

            if updated:
                self.events = self.events[-100:]
                self._persist_locked()

        if updated and self.audit is not None:
            server, raw_tool = (
                tool_name.split("__", 1) if "__" in tool_name else (None, tool_name)
            )
            self.audit.log(
                "taint",
                server=server,
                tool=raw_tool,
                decision="ALLOW",
                reasons=[
                    f"saw_private={self.saw_private}",
                    f"saw_untrusted={self.saw_untrusted}",
                ],
                preview=f"labels={effective_labels}",
            )

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of current taint state."""
        with self._lock:
            self._check_reset_marker_locked()
            self._apply_decay_locked()
            return self._snapshot_dict_locked()

    def _snapshot_dict_locked(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "saw_private": self.saw_private,
            "saw_untrusted": self.saw_untrusted,
            "private_ts": self.private_ts,
            "untrusted_ts": self.untrusted_ts,
            "private_sources": list(self.private_sources),
            "untrusted_sources": list(self.untrusted_sources),
            "compromised": self.compromised,
            "compromised_ts": self.compromised_ts,
            "compromised_canary_id": self.compromised_canary_id,
            "ttl_minutes": self.ttl_minutes,
            "events": [asdict(e) for e in self.events[-20:]],
        }

    def _persist_locked(self) -> None:
        if self.snapshot_path is None:
            return
        try:
            self.snapshot_path.parent.mkdir(parents=True, exist_ok=True)
            self.snapshot_path.write_text(
                json.dumps(self._snapshot_dict_locked(), indent=2) + "\n",
                encoding="utf-8",
            )
        except OSError:
            pass
