from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List

from ..models import Finding


class Detector(ABC):
    """Base class for all detectors.

    A detector inspects text and returns zero or more findings. Detectors must be
    side-effect free so they can run on both prompts and model outputs.
    """

    name: str = "detector"

    @abstractmethod
    def scan(self, text: str) -> List[Finding]:  # pragma: no cover - interface
        raise NotImplementedError
