"""Optional ML classifier plug-in.

The heuristic detectors are fast and transparent but can be paraphrased around.
A transformer classifier generalises better at the cost of latency. Any object
with a ``score(text) -> float`` method (probability of injection, 0..1) can be
plugged into :class:`promptshield.Shield`.

Install the extra to use the bundled Hugging Face adapter::

    pip install "promptshield[ml]"
"""

from __future__ import annotations

from typing import Optional, Protocol, runtime_checkable


@runtime_checkable
class Classifier(Protocol):
    def score(self, text: str) -> float: ...


class HuggingFaceClassifier:
    """Wraps a Hugging Face text-classification model.

    The default model, ``protectai/deberta-v3-base-prompt-injection-v2``, is an
    openly licensed prompt-injection classifier. Any binary classifier works;
    set ``positive_label`` to the label that means "injection".
    """

    def __init__(self, model: str = "protectai/deberta-v3-base-prompt-injection-v2",
                 positive_label: str = "INJECTION", max_length: int = 512, device: Optional[int] = None):
        try:
            from transformers import pipeline  # type: ignore
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise ImportError("Install with: pip install 'promptshield[ml]'") from exc
        self.positive_label = positive_label.upper()
        self._pipe = pipeline("text-classification", model=model, truncation=True,
                              max_length=max_length, device=device, top_k=None)

    def score(self, text: str) -> float:  # pragma: no cover - needs model download
        results = self._pipe(text)
        if results and isinstance(results[0], list):
            results = results[0]
        for r in results:
            if r["label"].upper() == self.positive_label:
                return float(r["score"])
        return 0.0
