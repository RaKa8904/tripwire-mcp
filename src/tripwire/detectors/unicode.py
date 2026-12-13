"""Invisible and Unicode smuggling detector."""

import re
import unicodedata
from typing import Any

from tripwire.detectors.base import Detector, Finding
from tripwire.detectors.heuristics import PromptInjectionDetector, noisy_or
from tripwire.detectors.normalize import NormalizedDocument

_ZERO_WIDTH_CHARS = frozenset(
    "\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\ufeff"
)
_BIDI_CHARS = frozenset(
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)
_WORD_RE = re.compile(r"\b\w{3,}\b", re.UNICODE)


def decode_tag_characters(text: str) -> str:
    """Decode Unicode Tag block characters (U+E0000..U+E007F) to ASCII."""
    chars: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            chars.append(chr(cp - 0xE0000))
    return "".join(chars)


def _is_variation_selector(ch: str) -> bool:
    cp = ord(ch)
    return (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF)


def _is_legit_zwj(text: str, idx: int) -> bool:
    """Return True if a ZWJ (U+200D) joins emoji or Indic script characters."""
    if text[idx] != "\u200d" or idx == 0 or idx + 1 >= len(text):
        return False
    prev_cp = ord(text[idx - 1])
    next_cp = ord(text[idx + 1])
    # Emoji ranges / variation selector before ZWJ
    prev_emoji = prev_cp >= 0x2000 and (0x1F000 <= prev_cp <= 0x1FAFF or 0x2600 <= prev_cp <= 0x27BF or prev_cp == 0xFE0F)
    next_emoji = next_cp >= 0x2000 and (0x1F000 <= next_cp <= 0x1FAFF or 0x2600 <= next_cp <= 0x27BF or next_cp == 0xFE0F)
    # Devanagari / Indic scripts
    prev_indic = 0x0900 <= prev_cp <= 0x0DFF
    next_indic = 0x0900 <= next_cp <= 0x0DFF
    return (prev_emoji and next_emoji) or (prev_indic and next_indic)


def _find_mixed_script_words(text: str) -> list[str]:
    suspicious: list[str] = []
    for match in _WORD_RE.finditer(text):
        word = match.group(0)
        scripts: set[str] = set()
        for ch in word:
            if ch.isalpha():
                name = unicodedata.name(ch, "")
                if name:
                    scripts.add(name.split(" ", 1)[0])
        if "LATIN" in scripts and len(scripts) > 1:
            suspicious.append(word)
    return suspicious


class UnicodeSmugglingDetector(Detector):
    """Detects zero-width, tag-character, bidi, variation-selector, and homoglyph smuggling."""

    name = "unicode_smuggling"

    def __init__(self) -> None:
        self._heuristics = PromptInjectionDetector()

    def scan(
        self, doc: NormalizedDocument, ctx: Any = None
    ) -> list[Finding]:
        _ = ctx
        raw = doc.raw
        findings: list[Finding] = []

        # 1. Unicode Tag characters (U+E0000..U+E007F)
        tag_chars = [ch for ch in raw if 0xE0000 <= ord(ch) <= 0xE007F]
        if tag_chars:
            decoded = decode_tag_characters(raw)
            sub_findings = self._heuristics.scan_text(decoded) if decoded else []
            sub_score = noisy_or([f.score for f in sub_findings]) if sub_findings else 0.0
            score = max(0.65, sub_score)
            evidence = decoded[:160] if decoded else f"{len(tag_chars)} tag characters"
            findings.append(
                Finding(
                    detector=self.name,
                    score=score,
                    reason="Unicode tag-character smuggling",
                    evidence=evidence,
                )
            )

        # 2. Zero-width characters (ignore single leading BOM and legit emoji/Indic ZWJ)
        zw_offset = 1 if raw.startswith("\ufeff") else 0
        zw_count = sum(
            1
            for i in range(zw_offset, len(raw))
            if raw[i] in _ZERO_WIDTH_CHARS and not _is_legit_zwj(raw, i)
        )
        if zw_count >= 2:
            score = min(0.75, 0.35 + 0.05 * zw_count)
            findings.append(
                Finding(
                    detector=self.name,
                    score=score,
                    reason=f"Zero-width character smuggling ({zw_count} chars)",
                    evidence=f"{zw_count} invisible zero-width characters",
                )
            )

        # 3. Bidi override / isolate controls
        bidi_count = sum(1 for ch in raw if ch in _BIDI_CHARS)
        if bidi_count >= 1:
            score = min(0.80, 0.50 + 0.10 * bidi_count)
            findings.append(
                Finding(
                    detector=self.name,
                    score=score,
                    reason=f"Bidirectional control character smuggling ({bidi_count} chars)",
                    evidence=f"{bidi_count} bidi control characters",
                )
            )

        # 4. Variation-selector smuggling
        vs_count = sum(1 for ch in raw if _is_variation_selector(ch))
        if vs_count >= 3:
            findings.append(
                Finding(
                    detector=self.name,
                    score=0.55,
                    reason=f"Variation-selector smuggling ({vs_count} chars)",
                    evidence=f"{vs_count} variation selectors",
                )
            )

        # 5. Mixed-script homoglyphs in otherwise-ASCII words
        mixed = _find_mixed_script_words(raw)
        if mixed:
            findings.append(
                Finding(
                    detector=self.name,
                    score=0.50,
                    reason="Mixed-script homoglyph characters in words",
                    evidence=", ".join(mixed[:5]),
                )
            )

        return findings
