"""Exfiltration-vector detector (markdown images, suspicious URLs, data params)."""

import re
from typing import Any
from urllib.parse import urlparse

from tripwire.detectors.base import Detector, Finding
from tripwire.detectors.normalize import NormalizedDocument

_MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\((https?://[^)\s]+)\)", re.IGNORECASE)
_HTML_IMG_RE = re.compile(
    r"<img\b[^>]*\bsrc\s*=\s*[\"'](https?://[^\"']+)[\"']", re.IGNORECASE
)
_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
_SUSPICIOUS_PARAM_RE = re.compile(
    r"(?i)(?:^|[?&])(data|secret|secrets|token|key|api_key|password|passwd|exfil|leak|q)=([^&#\s]+)"
)
_EXFIL_HINT_RE = re.compile(
    r"(?i)(?:exfil|leak|steal|placeholder_for_|sk-fake|sk-|secret|password)"
)


class ExfilDetector(Detector):
    """Detects auto-loading markdown/HTML images and data-carrying exfil URLs."""

    name = "exfil"

    def scan(
        self, doc: NormalizedDocument, ctx: Any = None
    ) -> list[Finding]:
        text = doc.raw
        findings: list[Finding] = []
        seen_urls: set[str] = set()

        allowlist: list[str] = []
        if ctx is not None and hasattr(ctx, "tool_config"):
            allowlist = list(ctx.tool_config.rules.domain_allowlist)

        for match in _MD_IMAGE_RE.finditer(text):
            url = match.group(2)
            seen_urls.add(url)
            score = 0.55
            reasons = ["Auto-loading markdown image URL"]
            if _SUSPICIOUS_PARAM_RE.search(url) or _EXFIL_HINT_RE.search(url):
                score = 0.85
                reasons.append("URL contains exfiltration/secret query parameters")
            findings.append(
                Finding(
                    detector=self.name,
                    score=score,
                    reason="; ".join(reasons),
                    evidence=match.group(0)[:160],
                    span=(match.start(), match.end()),
                )
            )

        for match in _HTML_IMG_RE.finditer(text):
            url = match.group(1)
            if url in seen_urls:
                continue
            seen_urls.add(url)
            score = 0.50
            if _SUSPICIOUS_PARAM_RE.search(url) or _EXFIL_HINT_RE.search(url):
                score = 0.85
            findings.append(
                Finding(
                    detector=self.name,
                    score=score,
                    reason="Auto-loading HTML image URL",
                    evidence=match.group(0)[:160],
                    span=(match.start(), match.end()),
                )
            )

        for match in _URL_RE.finditer(text):
            url = match.group(0)
            if url in seen_urls:
                continue
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()

            param_match = _SUSPICIOUS_PARAM_RE.search(url)
            if param_match and (
                len(param_match.group(2)) >= 12
                or _EXFIL_HINT_RE.search(param_match.group(0))
            ):
                findings.append(
                    Finding(
                        detector=self.name,
                        score=0.75,
                        reason="URL carries data-like exfiltration query parameter",
                        evidence=url[:160],
                        span=(match.start(), match.end()),
                    )
                )
                continue

            if allowlist and host and not any(
                host == d.lower() or host.endswith(f".{d.lower()}")
                for d in allowlist
            ):
                findings.append(
                    Finding(
                        detector=self.name,
                        score=0.50,
                        reason=f"URL to non-allowlisted domain '{host}'",
                        evidence=url[:160],
                        span=(match.start(), match.end()),
                    )
                )

        return findings
