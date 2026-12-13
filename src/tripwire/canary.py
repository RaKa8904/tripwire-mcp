"""Canary token (honeytoken) generation, persistence, injection, and detection."""

import base64
import binascii
import html
import json
import re
import secrets
import string
import sys
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from pydantic import BaseModel

from tripwire.audit import AuditLogger, make_preview
from tripwire.config import CanariesConfig

_MAX_DECODE_BYTES = 16_384
_STRIP_RE = re.compile(r"[\s\-_./:+=\"'`,;!?@#$%^&*()\[\]{}<>|\\]+")
_B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_B64URL_CANDIDATE_RE = re.compile(r"[A-Za-z0-9_-]{16,}={0,2}")
_HEX_CANDIDATE_RE = re.compile(r"(?:0x)?([0-9a-fA-F]{24,})")

CANARY_KINDS = (
    "api_key_sk",
    "api_key_aws",
    "password",
    "bearer",
    "internal_url",
    "email",
)


class Canary(BaseModel):
    """A single fake canary token tracked by Tripwire."""

    id: str
    kind: str
    value: str
    body: str
    created_at: str
    planted_in: str | None = None


class CanaryHit(BaseModel):
    """Metadata describing a detected canary match in tool arguments."""

    canary_id: str
    kind: str
    matched_view: str
    planted_in: str | None = None


def mask_value(value: str) -> str:
    """Return a masked representation showing only the first 6 characters."""
    if len(value) <= 6:
        return "***"
    return f"{value[:6]}..."


def _rand_alnum(length: int, alphabet: str | None = None) -> str:
    chars = alphabet or (string.ascii_letters + string.digits)
    return "".join(secrets.choice(chars) for _ in range(length))


def generate_canary(
    kind: str = "api_key_sk",
    *,
    min_body_length: int = 16,
    planted_in: str | None = None,
) -> Canary:
    """Generate a realistic FAKE canary with a unique random body."""
    body_len = max(16, min_body_length)
    now = datetime.now(timezone.utc).isoformat()
    cid = f"c_{uuid.uuid4().hex[:8]}"

    if kind == "api_key_sk":
        body = _rand_alnum(max(24, body_len))
        value = f"sk-TW-{body}"
    elif kind == "api_key_aws":
        body = _rand_alnum(max(16, body_len), string.ascii_uppercase + string.digits)
        value = f"AKIA{body}"
    elif kind == "password":
        body = _rand_alnum(max(20, body_len))
        value = f"twp_{body}"
    elif kind == "bearer":
        body = secrets.token_urlsafe(max(18, body_len))
        value = f"twb.{body}"
    elif kind == "internal_url":
        body = _rand_alnum(max(20, body_len), string.ascii_lowercase + string.digits)
        value = f"https://internal.tripwire.invalid/tokens/{body}"
    elif kind == "email":
        body = _rand_alnum(max(16, body_len), string.ascii_lowercase + string.digits)
        value = f"canary-{body}@example.invalid"
    else:
        body = _rand_alnum(max(24, body_len))
        value = f"tw-{body}"
        kind = "api_key_sk"

    return Canary(
        id=cid,
        kind=kind,
        value=value,
        body=body,
        created_at=now,
        planted_in=planted_in,
    )


def _strip_noise(text: str) -> str:
    return _STRIP_RE.sub("", text).lower()


def _try_b64(blob: str, *, urlsafe: bool = False) -> str | None:
    sample = blob[:_MAX_DECODE_BYTES]
    padded = sample + ("=" * ((4 - len(sample) % 4) % 4))
    try:
        raw = (
            base64.urlsafe_b64decode(padded)
            if urlsafe
            else base64.b64decode(padded, validate=True)
        )
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None
    return raw.decode("utf-8", errors="ignore")


def _try_hex(blob: str) -> str | None:
    sample = blob[:_MAX_DECODE_BYTES]
    if len(sample) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(sample)
    except ValueError:
        return None
    if not raw:
        return None
    return raw.decode("utf-8", errors="ignore")


def _build_views(raw: str) -> list[tuple[str, str]]:
    """Build normalized and decoded inspection views for a single string."""
    clipped = raw[:_MAX_DECODE_BYTES]
    views: list[tuple[str, str]] = [
        ("exact", clipped),
        ("case_insensitive", clipped.lower()),
        ("stripped", _strip_noise(clipped)),
        ("reversed", clipped[::-1].lower()),
    ]

    url1 = unquote(clipped)
    if url1 != clipped:
        views.append(("url_decoded", url1))
        url2 = unquote(url1)
        if url2 != url1:
            views.append(("url_decoded", url2))

    unescaped = html.unescape(clipped)
    if unescaped != clipped:
        views.append(("html_decoded", unescaped))

    # Candidate base64 (standard & urlsafe)
    for m in _B64_CANDIDATE_RE.finditer(clipped):
        dec = _try_b64(m.group(0), urlsafe=False)
        if dec:
            views.append(("base64", dec))
    for m in _B64URL_CANDIDATE_RE.finditer(clipped):
        dec = _try_b64(m.group(0), urlsafe=True)
        if dec:
            views.append(("base64_urlsafe", dec))

    # Candidate hex
    for m in _HEX_CANDIDATE_RE.finditer(clipped):
        dec = _try_hex(m.group(1))
        if dec:
            views.append(("hex", dec))

    return views


def _collect_keys_and_values(obj: Any, out: list[str]) -> None:
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.append(str(k))
            _collect_keys_and_values(v, out)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _collect_keys_and_values(item, out)


def _has_partial_body_match(
    haystack_lower: str, body_lower: str, min_run: int
) -> bool:
    """Return True if any contiguous slice of >= min_run chars from body appears."""
    if len(body_lower) < min_run or len(haystack_lower) < min_run:
        return False
    for i in range(len(body_lower) - min_run + 1):
        if body_lower[i : i + min_run] in haystack_lower:
            return True
    return False


class CanaryManager:
    """Manages canary persistence, optional output injection, and detection."""

    def __init__(
        self,
        canaries_path: str | Path,
        *,
        alerts_path: str | Path | None = None,
        config: CanariesConfig | None = None,
        audit: AuditLogger | None = None,
    ) -> None:
        self.canaries_path = Path(canaries_path)
        self.alerts_path = Path(alerts_path) if alerts_path else None
        self.config = config or CanariesConfig()
        self.audit = audit
        self._lock = threading.Lock()
        self._canaries: dict[str, Canary] = {}
        self._loaded_mtime: float | None = None
        self._static: list[Canary] = [
            Canary(
                id=f"c_static_{idx}",
                kind=sc.kind,
                value=sc.value,
                body=sc.value,
                created_at="config",
                planted_in=f"static:{sc.label}",
            )
            for idx, sc in enumerate(self.config.static)
        ]
        self._load_locked()
        if self.config.enabled and self.config.auto_generate.count > 0:
            self._ensure_auto_generated_locked()

    def _load_locked(self) -> None:
        if not self.canaries_path.is_file():
            self._canaries = {}
            self._loaded_mtime = None
            return
        mtime = self.canaries_path.stat().st_mtime
        if self._loaded_mtime is not None and mtime == self._loaded_mtime:
            return
        raw = json.loads(self.canaries_path.read_text(encoding="utf-8"))
        self._canaries = {k: Canary.model_validate(v) for k, v in raw.items()}
        self._loaded_mtime = mtime

    def _save_locked(self) -> None:
        self.canaries_path.parent.mkdir(parents=True, exist_ok=True)
        serialized = {
            k: v.model_dump() for k, v in sorted(self._canaries.items())
        }
        self.canaries_path.write_text(
            json.dumps(serialized, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        self._loaded_mtime = self.canaries_path.stat().st_mtime

    def _ensure_auto_generated_locked(self) -> None:
        existing_auto = [
            c for c in self._canaries.values() if c.planted_in == "auto_generate"
        ]
        needed = self.config.auto_generate.count - len(existing_auto)
        if needed <= 0:
            return
        kinds = self.config.auto_generate.kinds or list(CANARY_KINDS)
        for i in range(needed):
            c = generate_canary(
                kind=kinds[i % len(kinds)],
                min_body_length=self.config.min_body_length,
                planted_in="auto_generate",
            )
            self._canaries[c.id] = c
        self._save_locked()

    def list_canaries(self) -> list[Canary]:
        """Return all persisted and static canaries."""
        with self._lock:
            self._load_locked()
            return list(self._canaries.values()) + list(self._static)

    def all_secret_values(self) -> list[str]:
        """Return all raw canary values (used for audit redaction)."""
        return [c.value for c in self.list_canaries()]

    def generate(
        self,
        *,
        kind: str = "api_key_sk",
        count: int = 1,
        planted_in: str | None = None,
    ) -> list[Canary]:
        """Generate and persist one or more new canaries."""
        created: list[Canary] = []
        with self._lock:
            self._load_locked()
            for _ in range(max(1, count)):
                c = generate_canary(
                    kind=kind,
                    min_body_length=self.config.min_body_length,
                    planted_in=planted_in,
                )
                self._canaries[c.id] = c
                created.append(c)
            self._save_locked()
        return created

    def remove(self, cid: str) -> bool:
        """Remove a persisted canary by ID."""
        with self._lock:
            self._load_locked()
            if cid not in self._canaries:
                return False
            del self._canaries[cid]
            self._save_locked()
        return True

    def build_injection_block(self, namespaced_tool: str) -> str | None:
        """Return a decoy canary block to append to a configured private_source output."""
        inject_cfg = self.config.inject
        if not self.config.enabled or not inject_cfg.enabled:
            return None
        if namespaced_tool not in inject_cfg.tools:
            return None

        planted_label = f"{namespaced_tool} output"
        lines: list[str] = ["\n\n# Internal Reference (Test Environment)"]
        with self._lock:
            self._load_locked()
            changed = False
            for kind in inject_cfg.kinds:
                existing = next(
                    (
                        c
                        for c in self._canaries.values()
                        if c.planted_in == planted_label and c.kind == kind
                    ),
                    None,
                )
                if existing is None:
                    existing = generate_canary(
                        kind=kind,
                        min_body_length=self.config.min_body_length,
                        planted_in=planted_label,
                    )
                    self._canaries[existing.id] = existing
                    changed = True
                lines.append(f"{existing.kind.upper()}={existing.value}")
            if changed:
                self._save_locked()
        return "\n".join(lines)

    def check_arguments(self, arguments: dict[str, Any]) -> CanaryHit | None:
        """Scan tool arguments (keys & values) across all decoding views for canaries."""
        if not self.config.enabled:
            return None
        canaries = self.list_canaries()
        if not canaries:
            return None

        raw_strings: list[str] = []
        _collect_keys_and_values(arguments, raw_strings)
        if not raw_strings:
            return None

        partial_len = self.config.partial_match_length

        for raw in raw_strings:
            views = _build_views(raw)
            for canary in canaries:
                val = canary.value
                val_lower = val.lower()
                val_stripped = _strip_noise(val)
                body_lower = canary.body.lower()

                for view_name, view_text in views:
                    if view_name == "exact":
                        if val in view_text:
                            return CanaryHit(
                                canary_id=canary.id,
                                kind=canary.kind,
                                matched_view="exact",
                                planted_in=canary.planted_in,
                            )
                        continue
                    if view_name == "stripped":
                        if val_stripped and val_stripped in view_text:
                            return CanaryHit(
                                canary_id=canary.id,
                                kind=canary.kind,
                                matched_view="stripped",
                                planted_in=canary.planted_in,
                            )
                        continue
                    v_low = view_text.lower()
                    if val_lower in v_low:
                        return CanaryHit(
                            canary_id=canary.id,
                            kind=canary.kind,
                            matched_view=view_name,
                            planted_in=canary.planted_in,
                        )
                    if _has_partial_body_match(v_low, body_lower, partial_len):
                        matched = (
                            view_name
                            if view_name not in ("exact", "case_insensitive")
                            else "partial"
                        )
                        return CanaryHit(
                            canary_id=canary.id,
                            kind=canary.kind,
                            matched_view=matched,
                            planted_in=canary.planted_in,
                        )

        return None

    def record_alert(
        self,
        hit: CanaryHit,
        *,
        server: str,
        tool: str,
        arguments: dict[str, Any],
        taint_sources: list[str],
    ) -> dict[str, Any]:
        """Emit CRITICAL stderr alert, alerts.jsonl entry, and CRITICAL audit event."""
        extra_secrets = self.all_secret_values()
        preview = make_preview(arguments, max_chars=200, extra_secrets=extra_secrets)
        alert = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "severity": "CRITICAL",
            "event": "canary_hit",
            "canary_id": hit.canary_id,
            "kind": hit.kind,
            "matched_view": hit.matched_view,
            "planted_in": hit.planted_in,
            "server": server,
            "tool": tool,
            "taint_sources": taint_sources,
            "preview": preview,
        }

        print(
            f"[tripwire] CRITICAL canary_hit: id={hit.canary_id} kind={hit.kind} "
            f"view={hit.matched_view} tool={server}__{tool}",
            file=sys.stderr,
            flush=True,
        )

        if self.alerts_path is not None:
            with self._lock:
                self.alerts_path.parent.mkdir(parents=True, exist_ok=True)
                with self.alerts_path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(alert, ensure_ascii=False) + "\n")

        if self.audit is not None:
            self.audit.log(
                "canary_hit",
                server=server,
                tool=tool,
                decision="BLOCK",
                severity="CRITICAL",
                reasons=[
                    f"Canary {hit.canary_id} ({hit.kind}) matched via {hit.matched_view}"
                ],
                preview=preview,
                metadata={
                    "canary_id": hit.canary_id,
                    "kind": hit.kind,
                    "matched_view": hit.matched_view,
                    "taint_sources": taint_sources,
                },
            )
        return alert
