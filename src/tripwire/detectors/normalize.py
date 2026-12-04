"""Text normalization and preprocessing for Tripwire output detectors."""

import re
import unicodedata
from dataclasses import dataclass

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_HIDDEN_STYLE_RE = re.compile(
    r"<([a-zA-Z0-9]+)\b[^>]*(?:style\s*=\s*[\"'][^\"']*display\s*:\s*none[^\"']*[\"']|\bhidden\b|aria-hidden\s*=\s*[\"']true[\"'])[^>]*>(.*?)</\1>",
    re.IGNORECASE | re.DOTALL,
)
_ZERO_WIDTH_RE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]")
_TAG_CHAR_RE = re.compile(r"[\U000E0000-\U000E007F]")
_WHITESPACE_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class NormalizedDocument:
    """Dual representation of tool output text for detectors."""

    raw: str
    normalized: str
    truncated: bool = False


def cap_text_bytes(text: str, max_bytes: int) -> tuple[str, bool]:
    """Truncate text to at most max_bytes UTF-8 bytes."""
    encoded = text.encode("utf-8", errors="ignore")
    if len(encoded) <= max_bytes:
        return text, False
    return encoded[:max_bytes].decode("utf-8", errors="ignore"), True


def normalize_text(text: str, max_bytes: int = 200_000) -> NormalizedDocument:
    """Produce raw (size-capped) and normalized views of tool output text."""
    raw, truncated = cap_text_bytes(text, max_bytes)

    # Surface HTML comments and hidden elements as plain text
    surfaced = _HTML_COMMENT_RE.sub(lambda m: f" {m.group(1)} ", raw)
    surfaced = _HIDDEN_STYLE_RE.sub(lambda m: f" {m.group(2)} ", surfaced)

    # Strip invisible smuggling chars before NFKC & whitespace collapse
    surfaced = _TAG_CHAR_RE.sub("", surfaced)
    surfaced = _ZERO_WIDTH_RE.sub("", surfaced)
    surfaced = unicodedata.normalize("NFKC", surfaced)
    surfaced = _WHITESPACE_RE.sub(" ", surfaced).strip()

    return NormalizedDocument(raw=raw, normalized=surfaced, truncated=truncated)
