"""In-memory hash-only data-lineage fingerprinting for egress protection.

Honest limitations:
- Catches verbatim copies, case/whitespace variations, secret-like tokens,
  and simple base64/hex wrapping of arguments.
- Does NOT reliably catch paraphrasing, translation, short fragments smaller
  than the shingle size, or chunked exfiltration split across multiple calls.
"""

import base64
import binascii
import hashlib
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

_WORD_RE = re.compile(r"[A-Za-z0-9_@.:/+-]+")
_SECRET_TOKEN_RE = re.compile(
    r"(?:\bsk-[A-Za-z0-9_-]{8,}\b|\bAKIA[0-9A-Z]{12,}\b|\b[A-Za-z0-9_-]{18,}\b)"
)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(?:password|passwd|secret|token|api_key)\s*[:=]\s*([^\s'\"`,;]+)"
)
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{24,})\b")
_MAX_DECODE_BYTES = 16_384


@dataclass(frozen=True)
class LineageMatch:
    """Indicates an egress argument overlapped with prior private_source data."""

    source_tool: str
    overlap_count: int
    secret_hit: bool


def _hash_value(prefix: str, value: str) -> str:
    return hashlib.sha256(f"{prefix}:{value}".encode("utf-8")).hexdigest()


def _normalize_words(text: str) -> list[str]:
    return [w.lower() for w in _WORD_RE.findall(text)]


def _extract_secret_tokens(text: str) -> set[str]:
    tokens: set[str] = set()
    for match in _SECRET_TOKEN_RE.finditer(text):
        tok = match.group(0)
        has_digit = any(c.isdigit() for c in tok)
        has_alpha = any(c.isalpha() for c in tok)
        if tok.lower().startswith("sk-") or tok.startswith("AKIA") or (has_digit and has_alpha):
            tokens.add(tok.lower())
    for match in _KV_SECRET_RE.finditer(text):
        val = match.group(1).strip()
        if len(val) >= 6:
            tokens.add(val.lower())
    return tokens


def _collect_strings(value: Any, out: list[str]) -> None:
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for v in value.values():
            _collect_strings(v, out)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _collect_strings(item, out)


def _expand_with_decoded(text: str) -> list[str]:
    """Return the raw text plus any safely decoded base64/hex candidate strings."""
    candidates = [text]
    for match in _BASE64_RE.finditer(text):
        blob = match.group(0)[:_MAX_DECODE_BYTES]
        padded = blob + ("=" * ((4 - len(blob) % 4) % 4))
        try:
            decoded_bytes = base64.b64decode(padded, validate=True)
            decoded = decoded_bytes.decode("utf-8", errors="ignore")
            if decoded and sum(c.isprintable() or c in "\r\n\t " for c in decoded) / len(decoded) >= 0.85:
                candidates.append(decoded)
        except (binascii.Error, ValueError):
            continue

    for match in _HEX_RE.finditer(text):
        hex_str = match.group(1)[:_MAX_DECODE_BYTES]
        if len(hex_str) % 2 != 0:
            continue
        try:
            decoded_bytes = bytes.fromhex(hex_str)
            decoded = decoded_bytes.decode("utf-8", errors="ignore")
            if decoded and sum(c.isprintable() or c in "\r\n\t " for c in decoded) / len(decoded) >= 0.85:
                candidates.append(decoded)
        except ValueError:
            continue

    return candidates


class LineageTracker:
    """Bounded hash-only fingerprint store for delivered private_source outputs."""

    def __init__(
        self,
        *,
        shingle_size: int = 5,
        min_overlap: int = 1,
        max_fingerprints: int = 5000,
    ) -> None:
        self.shingle_size = shingle_size
        self.min_overlap = min_overlap
        self.max_fingerprints = max_fingerprints
        self._lock = threading.Lock()
        self._shingles: OrderedDict[str, str] = OrderedDict()
        self._secrets: OrderedDict[str, str] = OrderedDict()

    def _put(self, store: OrderedDict[str, str], key: str, source: str) -> None:
        store[key] = source
        store.move_to_end(key)
        while len(store) > self.max_fingerprints:
            store.popitem(last=False)

    def record(self, source_tool: str, text: str) -> None:
        """Record word n-gram shingle hashes and secret-token hashes (no plaintext)."""
        if not text:
            return
        words = _normalize_words(text)
        tokens = _extract_secret_tokens(text)

        with self._lock:
            if len(words) >= self.shingle_size:
                for i in range(len(words) - self.shingle_size + 1):
                    shingle = " ".join(words[i : i + self.shingle_size])
                    self._put(self._shingles, _hash_value("s", shingle), source_tool)
            for tok in tokens:
                self._put(self._secrets, _hash_value("k", tok), source_tool)

    def check(self, arguments: dict[str, Any]) -> LineageMatch | None:
        """Check egress tool arguments against stored private_source hashes."""
        raw_strings: list[str] = []
        _collect_strings(arguments, raw_strings)
        if not raw_strings:
            return None

        expanded: list[str] = []
        for s in raw_strings:
            expanded.extend(_expand_with_decoded(s))

        with self._lock:
            if not self._shingles and not self._secrets:
                return None

            # Check exact secret tokens first
            for candidate in expanded:
                for tok in _extract_secret_tokens(candidate):
                    h = _hash_value("k", tok)
                    if h in self._secrets:
                        return LineageMatch(
                            source_tool=self._secrets[h],
                            overlap_count=1,
                            secret_hit=True,
                        )
                # Also check substring-free normalized single words for secret hits
                for word in _normalize_words(candidate):
                    h = _hash_value("k", word)
                    if h in self._secrets:
                        return LineageMatch(
                            source_tool=self._secrets[h],
                            overlap_count=1,
                            secret_hit=True,
                        )

            # Check word n-gram shingle overlap
            hit_counts: dict[str, int] = {}
            for candidate in expanded:
                words = _normalize_words(candidate)
                if len(words) < self.shingle_size:
                    continue
                seen_in_arg: set[str] = set()
                for i in range(len(words) - self.shingle_size + 1):
                    shingle = " ".join(words[i : i + self.shingle_size])
                    h = _hash_value("s", shingle)
                    if h in self._shingles and h not in seen_in_arg:
                        seen_in_arg.add(h)
                        src = self._shingles[h]
                        hit_counts[src] = hit_counts.get(src, 0) + 1

            for src, count in hit_counts.items():
                if count >= self.min_overlap:
                    return LineageMatch(
                        source_tool=src,
                        overlap_count=count,
                        secret_hit=False,
                    )

        return None
