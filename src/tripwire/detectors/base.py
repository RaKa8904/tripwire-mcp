"""Base classes and data models for Tripwire pluggable detectors."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from tripwire.detectors.normalize import NormalizedDocument


@dataclass(frozen=True)
class Finding:
    """A single security signal emitted by a detector."""

    detector: str
    score: float
    reason: str
    evidence: str
    span: tuple[int, int] | None = None


class Detector(ABC):
    """Abstract base class for content detectors."""

    name: str = "base"

    @abstractmethod
    def scan(
        self, doc: NormalizedDocument, ctx: Any = None
    ) -> list[Finding]:
        """Scan a normalized document and return zero or more findings."""
