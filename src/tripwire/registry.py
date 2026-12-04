"""Tool pinning (rug-pull defense) registry."""

import difflib
import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import mcp.types as types
from pydantic import BaseModel, Field

from tripwire.audit import AuditLogger

PinMode = Literal["tofu", "strict"]
PinStatus = Literal["ok", "new", "changed", "unapproved"]


class PinnedTool(BaseModel):
    """Stored pin metadata for a single namespaced tool."""

    hash: str
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    first_seen: str
    approved_at: str | None = None


def compute_tool_hash(
    name: str,
    description: str | None,
    input_schema: dict[str, Any] | None,
) -> str:
    """Compute a stable SHA-256 hash over canonical JSON of tool metadata."""
    payload = {
        "name": name,
        "description": description or "",
        "inputSchema": input_schema or {},
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_tool_diff(pinned: PinnedTool, current: types.Tool) -> str:
    """Return a human-readable diff between a pinned tool and live tool."""
    parts: list[str] = []
    old_desc = (pinned.description or "").splitlines()
    new_desc = (current.description or "").splitlines()
    if old_desc != new_desc:
        diff_lines = list(
            difflib.unified_diff(
                old_desc,
                new_desc,
                fromfile="pinned.description",
                tofile="current.description",
                lineterm="",
            )
        )
        parts.append("\n".join(diff_lines))

    old_schema = json.dumps(pinned.input_schema, sort_keys=True, indent=2)
    new_schema = json.dumps(current.input_schema or {}, sort_keys=True, indent=2)
    if old_schema != new_schema:
        schema_diff = list(
            difflib.unified_diff(
                old_schema.splitlines(),
                new_schema.splitlines(),
                fromfile="pinned.inputSchema",
                tofile="current.inputSchema",
                lineterm="",
            )
        )
        parts.append("\n".join(schema_diff))

    return "\n".join(parts) if parts else "hash mismatch"


def _split_namespaced(namespaced_tool: str) -> tuple[str | None, str]:
    if "__" in namespaced_tool:
        server, tool = namespaced_tool.split("__", 1)
        return server, tool
    return None, namespaced_tool


class ToolRegistry:
    """Manages SHA-256 tool pins in .tripwire/pins.json."""

    def __init__(
        self,
        pins_path: str | Path,
        mode: PinMode = "tofu",
        audit: AuditLogger | None = None,
    ) -> None:
        self.pins_path = Path(pins_path)
        self.mode: PinMode = mode
        self.audit = audit
        self._lock = threading.Lock()
        self._pins: dict[str, PinnedTool] = {}
        self._loaded_mtime: float | None = None
        self._load_locked()

    def _load_locked(self) -> None:
        if not self.pins_path.is_file():
            self._pins = {}
            self._loaded_mtime = None
            return
        mtime = self.pins_path.stat().st_mtime
        if self._loaded_mtime is not None and mtime == self._loaded_mtime:
            return
        raw = json.loads(self.pins_path.read_text(encoding="utf-8"))
        self._pins = {
            k: PinnedTool.model_validate(v) for k, v in raw.items()
        }
        self._loaded_mtime = mtime

    def _save_locked(self) -> None:
        self.pins_path.parent.mkdir(parents=True, exist_ok=True)
        serialized = {
            k: v.model_dump() for k, v in sorted(self._pins.items())
        }
        self.pins_path.write_text(
            json.dumps(serialized, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        self._loaded_mtime = self.pins_path.stat().st_mtime

    @property
    def pins(self) -> dict[str, PinnedTool]:
        """Return a snapshot of all currently stored pins."""
        with self._lock:
            self._load_locked()
            return dict(self._pins)

    def verify_tool(
        self,
        namespaced_tool: str,
        tool: types.Tool,
        *,
        log_events: bool = True,
    ) -> tuple[PinStatus, str | None]:
        """Verify a live tool against stored pins.

        Returns:
            (status, diff_or_reason)
        """
        current_hash = compute_tool_hash(
            tool.name, tool.description, tool.input_schema
        )
        server_name, raw_tool_name = _split_namespaced(namespaced_tool)

        with self._lock:
            self._load_locked()
            pinned = self._pins.get(namespaced_tool)

            if pinned is None:
                now = datetime.now(timezone.utc).isoformat()
                if self.mode == "tofu":
                    self._pins[namespaced_tool] = PinnedTool(
                        hash=current_hash,
                        description=tool.description or "",
                        input_schema=dict(tool.input_schema or {}),
                        first_seen=now,
                        approved_at=now,
                    )
                    self._save_locked()
                    if log_events and self.audit is not None:
                        self.audit.log(
                            "pin_new",
                            server=server_name,
                            tool=raw_tool_name,
                            decision="ALLOW",
                            reasons=["Pinned on first use (TOFU)"],
                            preview=tool.description or "",
                        )
                    return "new", None

                if log_events and self.audit is not None:
                    self.audit.log(
                        "pin_new",
                        server=server_name,
                        tool=raw_tool_name,
                        decision="BLOCK",
                        reasons=["Unapproved tool under strict pinning mode"],
                        preview=tool.description or "",
                    )
                return "unapproved", "Tool is not approved under strict pinning policy."

            if pinned.hash == current_hash:
                return "ok", None

            diff_text = compute_tool_diff(pinned, tool)
            if log_events and self.audit is not None:
                self.audit.log(
                    "pin_changed",
                    server=server_name,
                    tool=raw_tool_name,
                    decision="BLOCK",
                    reasons=[f"Tool definition changed since approval: {diff_text}"],
                    preview=diff_text,
                )
            return "changed", diff_text

    def approve_tool(self, namespaced_tool: str, tool: types.Tool) -> PinnedTool:
        """Approve and pin (or re-pin) a tool definition."""
        now = datetime.now(timezone.utc).isoformat()
        current_hash = compute_tool_hash(
            tool.name, tool.description, tool.input_schema
        )
        server_name, raw_tool_name = _split_namespaced(namespaced_tool)

        with self._lock:
            self._load_locked()
            existing = self._pins.get(namespaced_tool)
            first_seen = existing.first_seen if existing else now
            updated = PinnedTool(
                hash=current_hash,
                description=tool.description or "",
                input_schema=dict(tool.input_schema or {}),
                first_seen=first_seen,
                approved_at=now,
            )
            self._pins[namespaced_tool] = updated
            self._save_locked()

        if self.audit is not None:
            self.audit.log(
                "pin_approved",
                server=server_name,
                tool=raw_tool_name,
                decision="ALLOW",
                reasons=["Tool definition approved by operator"],
                preview=tool.description or "",
            )
        return updated
