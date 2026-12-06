"""Detects leakage of the system prompt in model output.

Two complementary techniques:

* **Canary tokens** - a random marker is embedded in the system prompt. If it
  ever shows up in the output the prompt was leaked, with zero false positives.
* **N-gram overlap** - long runs of words shared between the system prompt and
  the output indicate verbatim or near-verbatim disclosure.
"""

from __future__ import annotations

import re
import secrets
from typing import List, Optional, Set

from ..models import Finding, Severity
from ..normalize import normalize
from .base import Detector

_WORD = re.compile(r"[a-z0-9']+")


def make_canary(prefix: str = "PS") -> str:
    return f"{prefix}-CANARY-{secrets.token_hex(6)}"


def _ngrams(words: List[str], n: int) -> Set[tuple]:
    return {tuple(words[i : i + n]) for i in range(len(words) - n + 1)}


class LeakageDetector(Detector):
    name = "leakage"

    def __init__(self, system_prompt: Optional[str] = None, canary: Optional[str] = None,
                 ngram: int = 8, threshold: float = 0.15):
        self.system_prompt = system_prompt
        self.canary = canary
        self.ngram = ngram
        self.threshold = threshold
        self._sys_ngrams: Set[tuple] = set()
        if system_prompt:
            words = _WORD.findall(normalize(system_prompt))
            self._sys_ngrams = _ngrams(words, ngram)

    def scan(self, text: str) -> List[Finding]:
        findings: List[Finding] = []
        if self.canary and self.canary.lower() in text.lower():
            idx = text.lower().index(self.canary.lower())
            findings.append(Finding(self.name, "leakage.canary", Severity.CRITICAL,
                                    "Canary token from the system prompt appeared in output", 1.0,
                                    span=(idx, idx + len(self.canary)),
                                    metadata={"category": "prompt_leakage"}))
        if self._sys_ngrams:
            out_ngrams = _ngrams(_WORD.findall(normalize(text)), self.ngram)
            if out_ngrams:
                overlap = len(out_ngrams & self._sys_ngrams) / max(1, len(self._sys_ngrams))
                if overlap >= self.threshold:
                    findings.append(Finding(self.name, "leakage.overlap",
                                            Severity.HIGH if overlap < 0.5 else Severity.CRITICAL,
                                            f"Output reproduces {overlap:.0%} of the system prompt",
                                            min(1.0, 0.5 + overlap),
                                            metadata={"category": "prompt_leakage", "overlap": round(overlap, 3)}))
        return findings
