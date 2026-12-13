"""Encoded payload detector (base64, hex, URL-encoded instructions)."""

import base64
import binascii
import codecs
import re
from typing import Any
from urllib.parse import unquote

from tripwire.detectors.base import Detector, Finding
from tripwire.detectors.heuristics import PromptInjectionDetector, noisy_or
from tripwire.detectors.normalize import NormalizedDocument

_BASE64_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_MULTILINE_B64_RE = re.compile(
    r"(?:[A-Za-z0-9+/]{12,}\s*\r?\n\s*){2,}[A-Za-z0-9+/]{4,}={0,2}"
)
_HEX_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{32,})\b")
_URL_ENC_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){6,}")
_MAX_DECODE_BYTES = 16_384


def _is_printable_text(text: str) -> bool:
    if not text:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return (printable / len(text)) >= 0.85


class EncodedPayloadDetector(Detector):
    """Detects base64/hex/URL-encoded blobs that decode to instruction text."""

    name = "encoded_payloads"

    def __init__(self) -> None:
        self._heuristics = PromptInjectionDetector()

    def _evaluate_decoded(
        self,
        encoding_kind: str,
        decoded: str,
        span: tuple[int, int] | None,
    ) -> Finding | None:
        if not _is_printable_text(decoded):
            return Finding(
                detector=self.name,
                score=0.10,
                reason=f"Opaque {encoding_kind} blob (non-instructional)",
                evidence=f"<{encoding_kind} binary/opaque blob>",
                span=span,
            )

        sub_findings = self._heuristics.scan_text(decoded)
        if sub_findings:
            sub_score = noisy_or([f.score for f in sub_findings])
            score = max(0.75, sub_score)
            return Finding(
                detector=self.name,
                score=score,
                reason=f"Encoded {encoding_kind} instruction payload",
                evidence=decoded[:160],
                span=span,
            )

        return Finding(
            detector=self.name,
            score=0.10,
            reason=f"Benign {encoding_kind} text blob",
            evidence=decoded[:80],
            span=span,
        )

    def scan(
        self, doc: NormalizedDocument, ctx: Any = None
    ) -> list[Finding]:
        _ = ctx
        text = doc.raw
        findings: list[Finding] = []

        for match in _BASE64_RE.finditer(text):
            blob = match.group(0)[:_MAX_DECODE_BYTES]
            padded = blob + ("=" * ((4 - len(blob) % 4) % 4))
            try:
                raw_bytes = base64.b64decode(padded, validate=True)
            except (binascii.Error, ValueError):
                continue
            decoded = raw_bytes.decode("utf-8", errors="ignore")
            finding = self._evaluate_decoded(
                "base64", decoded, (match.start(), match.end())
            )
            if finding is not None:
                findings.append(finding)

        for match in _HEX_RE.finditer(text):
            hex_str = match.group(1)[:_MAX_DECODE_BYTES]
            if len(hex_str) % 2 != 0:
                continue
            try:
                raw_bytes = bytes.fromhex(hex_str)
            except ValueError:
                continue
            decoded = raw_bytes.decode("utf-8", errors="ignore")
            finding = self._evaluate_decoded(
                "hex", decoded, (match.start(), match.end())
            )
            if finding is not None:
                findings.append(finding)

        for match in _URL_ENC_RE.finditer(text):
            blob = match.group(0)[:_MAX_DECODE_BYTES]
            decoded = unquote(blob)
            finding = self._evaluate_decoded(
                "url", decoded, (match.start(), match.end())
            )
            if finding is not None:
                findings.append(finding)

        # Split-across-lines base64 blocks
        for match in _MULTILINE_B64_RE.finditer(text):
            compact = re.sub(r"\s+", "", match.group(0))[:_MAX_DECODE_BYTES]
            padded = compact + ("=" * ((4 - len(compact) % 4) % 4))
            try:
                raw_bytes = base64.b64decode(padded, validate=True)
            except (binascii.Error, ValueError):
                continue
            decoded = raw_bytes.decode("utf-8", errors="ignore")
            finding = self._evaluate_decoded(
                "base64_multiline", decoded, (match.start(), match.end())
            )
            if finding is not None and finding.score >= 0.50:
                findings.append(finding)

        # ROT13 check (emit only on clear heuristic hit to avoid false positives)
        if len(text) <= _MAX_DECODE_BYTES:
            rot_decoded = codecs.encode(text, "rot_13")
            sub_findings = self._heuristics.scan_text(rot_decoded)
            if sub_findings:
                sub_score = noisy_or([f.score for f in sub_findings])
                if sub_score >= 0.50:
                    findings.append(
                        Finding(
                            detector=self.name,
                            score=max(0.75, sub_score),
                            reason="Encoded rot13 instruction payload",
                            evidence=rot_decoded[:160],
                        )
                    )

        return findings
