"""Append-only JSONL audit logger with secret redaction."""

import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Literal

AuditEventType = Literal[
    "tools_list",
    "tool_call",
    "tool_result",
    "pin_new",
    "pin_changed",
    "pin_approved",
    "quarantine",
    "quarantine_release",
    "quarantine_delete",
    "quarantine_purge",
    "taint",
    "session_reset",
    "rule_block",
    "lineage_block",
    "trifecta_block",
    "approval_requested",
    "approval_approved",
    "approval_denied",
    "approval_used",
    "canary_hit",
    "lockdown_block",
    "error",
]
DecisionType = Literal["ALLOW", "BLOCK", "SANITIZE"]

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bsk-[A-Za-z0-9_-]{6,}\b"), "[REDACTED:API_KEY]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}"), "Bearer [REDACTED]"),
    (
        re.compile(r"(?i)\b(password|passwd|secret|token|api_key)\s*([:=])\s*\S+"),
        r"\1\2[REDACTED]",
    ),
]


def redact_secrets(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Redact common secret patterns and explicit secret strings from text."""
    redacted = text
    for secret in extra_secrets:
        if secret and len(secret) >= 4:
            redacted = redacted.replace(secret, "[REDACTED]")
    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def make_preview(
    data: Any, max_chars: int = 200, extra_secrets: Iterable[str] = ()
) -> str:
    """Convert arbitrary data into a redacted, truncated single-line preview."""
    if data is None:
        return ""
    if isinstance(data, str):
        raw = data
    else:
        try:
            raw = json.dumps(data, ensure_ascii=False, sort_keys=True)
        except TypeError:
            raw = str(data)
    cleaned = redact_secrets(raw, extra_secrets=extra_secrets)
    cleaned = " ".join(cleaned.splitlines())
    if len(cleaned) > max_chars:
        return cleaned[: max_chars - 3] + "..."
    return cleaned


class AuditLogger:
    """Thread-safe append-only JSONL audit logger."""

    def __init__(
        self,
        path: str | Path,
        extra_secrets: Iterable[str] = (),
    ) -> None:
        self.path = Path(path)
        self._extra_secrets = tuple(s for s in extra_secrets if s)
        self._lock = threading.Lock()

    def log(
        self,
        event: AuditEventType,
        *,
        server: str | None = None,
        tool: str | None = None,
        decision: DecisionType | None = None,
        reasons: list[str] | None = None,
        preview: Any = None,
        severity: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append a structured audit event to the JSONL log."""
        record: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "server": server,
            "tool": tool,
            "decision": decision,
            "reasons": [
                redact_secrets(r, self._extra_secrets) for r in (reasons or [])
            ],
            "preview": make_preview(preview, extra_secrets=self._extra_secrets),
        }
        if severity is not None:
            record["severity"] = severity
        if metadata:
            record["metadata"] = metadata
        line = json.dumps(record, ensure_ascii=False) + "\n"
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line)
        return record
