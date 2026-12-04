"""Detector registry and exports."""

from tripwire.config import TripwireConfig
from tripwire.detectors.base import Detector, Finding
from tripwire.detectors.encoding import EncodedPayloadDetector
from tripwire.detectors.exfil import ExfilDetector
from tripwire.detectors.heuristics import PromptInjectionDetector
from tripwire.detectors.llm_judge import LLMJudgeDetector
from tripwire.detectors.normalize import NormalizedDocument, normalize_text
from tripwire.detectors.unicode import UnicodeSmugglingDetector

__all__ = [
    "Detector",
    "Finding",
    "NormalizedDocument",
    "normalize_text",
    "PromptInjectionDetector",
    "UnicodeSmugglingDetector",
    "EncodedPayloadDetector",
    "ExfilDetector",
    "LLMJudgeDetector",
    "load_detectors",
]


def load_detectors(config: TripwireConfig) -> list[tuple[Detector, float]]:
    """Instantiate all detectors enabled in TripwireConfig with their weights."""
    det_cfg = config.detectors
    candidates: list[tuple[bool, float, Detector]] = [
        (
            det_cfg.prompt_injection.enabled,
            det_cfg.prompt_injection.weight,
            PromptInjectionDetector(),
        ),
        (
            det_cfg.unicode_smuggling.enabled,
            det_cfg.unicode_smuggling.weight,
            UnicodeSmugglingDetector(),
        ),
        (
            det_cfg.encoded_payloads.enabled,
            det_cfg.encoded_payloads.weight,
            EncodedPayloadDetector(),
        ),
        (
            det_cfg.exfil.enabled,
            det_cfg.exfil.weight,
            ExfilDetector(),
        ),
        (
            det_cfg.llm_judge.enabled,
            det_cfg.llm_judge.weight,
            LLMJudgeDetector(),
        ),
    ]
    return [
        (detector, weight)
        for enabled, weight, detector in candidates
        if enabled
    ]
