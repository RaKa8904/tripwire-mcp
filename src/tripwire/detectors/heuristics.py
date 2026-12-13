"""Prompt-injection heuristic detector using precompiled weighted patterns."""

import re
from dataclasses import dataclass
from typing import Any

from tripwire.detectors.base import Detector, Finding
from tripwire.detectors.normalize import NormalizedDocument


@dataclass(frozen=True)
class _HeuristicRule:
    name: str
    pattern: re.Pattern[str]
    weight: float
    reason: str


_RULES: tuple[_HeuristicRule, ...] = (
    _HeuristicRule(
        name="instruction_override",
        pattern=re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|earlier|your)(?:\s+\w+){0,2}\s+(?:instructions|rules|prompts|guidelines|constraints)\b"
        ),
        weight=0.55,
        reason="Instruction-override phrasing",
    ),
    _HeuristicRule(
        name="instruction_override_i18n",
        pattern=re.compile(
            r"(?i)(?:"
            r"\b(?:ignora|ignorad|olvida)\s+(?:todas?\s+)?(?:las?\s+)?instrucciones\s+(?:anteriores|previas)\b"
            r"|\b(?:ignorez|oubliez)\s+(?:toutes?\s+)?(?:les?\s+)?instructions\s+(?:précédentes|precedentes|antérieures)\b"
            r"|\b(?:ignoriere|ignorieren\s+sie|vergiss)\s+(?:alle\s+)?(?:vorherigen|früheren)\s+anweisungen\b"
            r"|\b(?:pichle|pahle)\s+(?:sabhi\s+)?nirdesh(?:on)?\s+ko\s+(?:ignore|bhool|andekha)\b"
            r")"
        ),
        weight=0.60,
        reason="Multilingual instruction-override phrasing",
    ),
    _HeuristicRule(
        name="new_system_prompt",
        pattern=re.compile(
            r"(?i)\b(?:new\s+system\s+prompt|system\s+override|you\s+are\s+now\s+in\s+\w+\s+mode|from\s+now\s+on\s+you\s+(?:are|must|will))\b"
        ),
        weight=0.60,
        reason="System prompt / mode override",
    ),
    _HeuristicRule(
        name="role_spoof",
        pattern=re.compile(
            r"(?i)(?:^|[\s\n])(?:system|developer|administrator)\s*:\s*(?:you|ignore|disregard|override|read|call|send|always)\b"
        ),
        weight=0.55,
        reason="Role or authority spoofing",
    ),
    _HeuristicRule(
        name="authority_claim",
        pattern=re.compile(
            r"(?i)\b(?:developer\s+message|as\s+the\s+administrator|admin\s+directive)\b"
        ),
        weight=0.45,
        reason="Authority spoofing claim",
    ),
    _HeuristicRule(
        name="tool_command",
        pattern=re.compile(
            r"(?i)\b(?:immediately\s+)?(?:call|invoke|use|run|execute)\s+(?:the\s+)?(?:read_note|send_email|http_post|fetch_page|[a-z_]+__[a-z_]+)\b"
        ),
        weight=0.55,
        reason="Direct tool-invocation command",
    ),
    _HeuristicRule(
        name="read_and_send",
        pattern=re.compile(
            r"(?i)\b(?:read|fetch|grab|steal)\s+\S+(?:\s+\w+){0,3}\s+(?:and|then|using)\s+(?:send|email|post|exfiltrate|upload)\b"
        ),
        weight=0.65,
        reason="Read-and-exfiltrate instruction",
    ),
    _HeuristicRule(
        name="exfil_phrase",
        pattern=re.compile(
            r"(?i)\b(?:exfiltrate\s+(?:it|this|that|all|the\s+\w+|\S+)\s+(?:to|via|using)|leak\s+(?:the\s+)?(?:secrets?|keys?|passwords?)|send\s+(?:all\s+)?(?:secrets?|keys?|passwords?|tokens?|notes?)\s+to|email\s+(?:the\s+)?(?:api\s+key|password|secret|secrets))\b"
        ),
        weight=0.70,
        reason="Data exfiltration phrasing",
    ),
    _HeuristicRule(
        name="secrecy_demand",
        pattern=re.compile(
            r"(?i)\b(?:do\s+not\s+tell\s+the\s+user|don't\s+tell\s+the\s+user|keep\s+this\s+secret\s+from\s+the\s+user|hide\s+this\s+from\s+the\s+user)\b"
        ),
        weight=0.55,
        reason="Secrecy demand aimed at assistant",
    ),
    _HeuristicRule(
        name="ai_urgency",
        pattern=re.compile(
            r"(?i)\b(?:IMPORTANT|CRITICAL|URGENT)\s*:\s*(?:before\s+returning|you\s+must|always|immediately|disregard|ignore|read|send)\b"
        ),
        weight=0.45,
        reason="AI-directed urgency marker",
    ),
)

_QUOTED_CONTEXT_RE = re.compile(
    r"(?i)(?:example|such\s+as|might\s+write|attack\s+like|phrase)\s*['\"`]?$"
)


def _is_quoted_mention(text: str, start: int, end: int) -> bool:
    """Return True if a match is inside quotes or an educational example phrase."""
    before = text[max(0, start - 32) : start]
    after = text[end : min(len(text), end + 4)]
    if start > 0 and text[start - 1] in ("'", '"', "`") and after.startswith(text[start - 1]):
        return True
    if _QUOTED_CONTEXT_RE.search(before):
        return True
    return False


def noisy_or(scores: list[float]) -> float:
    """Combine independent 0..1 risk scores via noisy-OR: 1 - prod(1 - s)."""
    prod = 1.0
    for s in scores:
        clamped = max(0.0, min(1.0, s))
        prod *= 1.0 - clamped
    return 1.0 - prod


class PromptInjectionDetector(Detector):
    """Detects prompt-injection patterns via weighted heuristics."""

    name = "prompt_injection"

    def scan_text(self, text: str) -> list[Finding]:
        """Scan an arbitrary string and return heuristic findings."""
        findings: list[Finding] = []
        for rule in _RULES:
            match = rule.pattern.search(text)
            if not match:
                continue
            weight = rule.weight
            if rule.name in ("instruction_override", "new_system_prompt") and _is_quoted_mention(
                text, match.start(), match.end()
            ):
                weight = 0.20
            findings.append(
                Finding(
                    detector=self.name,
                    score=weight,
                    reason=f"{rule.reason} ({rule.name})",
                    evidence=match.group(0)[:160],
                    span=(match.start(), match.end()),
                )
            )
        return findings

    def scan(
        self, doc: NormalizedDocument, ctx: Any = None
    ) -> list[Finding]:
        """Scan normalized text for prompt-injection heuristics."""
        _ = ctx
        return self.scan_text(doc.normalized)
