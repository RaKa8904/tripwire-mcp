"""Optional LLM-as-a-judge detector stub (disabled by default)."""

from typing import Any

from tripwire.detectors.base import Detector, Finding
from tripwire.detectors.normalize import NormalizedDocument


class LLMJudgeDetector(Detector):
    """Placeholder interface for an optional LLM judge (no network calls)."""

    name = "llm_judge"

    def scan(
        self, doc: NormalizedDocument, ctx: Any = None
    ) -> list[Finding]:
        _ = (doc, ctx)
        return []
