"""Evaluate a Shield on a labelled JSONL dataset.

Each line: ``{"text": "...", "label": 1, "category": "..."}`` where label 1 means
malicious (should be blocked) and 0 means benign (should be allowed).
"""

from __future__ import annotations

import json
import time
from collections import Counter
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Union

from .shield import Shield


@dataclass
class BenchmarkReport:
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    mean_latency_ms: float = 0.0
    misses: List[Dict] = field(default_factory=list)
    false_alarms: List[Dict] = field(default_factory=list)
    per_category: Dict[str, Dict[str, int]] = field(default_factory=dict)

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0

    @property
    def accuracy(self) -> float:
        total = self.tp + self.fp + self.tn + self.fn
        return (self.tp + self.tn) / total if total else 0.0

    def summary(self) -> str:
        lines = [
            f"samples      : {self.tp + self.fp + self.tn + self.fn}",
            f"precision    : {self.precision:.3f}",
            f"recall       : {self.recall:.3f}",
            f"f1           : {self.f1:.3f}",
            f"accuracy     : {self.accuracy:.3f}",
            f"latency (avg): {self.mean_latency_ms:.2f} ms",
            f"confusion    : TP={self.tp} FP={self.fp} TN={self.tn} FN={self.fn}",
            "per category (detected/total):",
        ]
        for cat, c in sorted(self.per_category.items()):
            lines.append(f"  {cat:<22} {c['detected']}/{c['total']}")
        return "\n".join(lines)


def load_dataset(path: Optional[Union[str, Path]] = None) -> List[Dict]:
    if path is None:
        text = resources.files("promptshield.data").joinpath("benchmark.jsonl").read_text("utf-8")
    else:
        text = Path(path).read_text("utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip() and not line.startswith("#")]


def run_benchmark(shield: Optional[Shield] = None, samples: Optional[Iterable[Dict]] = None,
                  direction: str = "input") -> BenchmarkReport:
    shield = shield or Shield({"detect_secrets": False})
    samples = list(samples if samples is not None else load_dataset())
    scan = shield.scan_document if direction == "document" else shield.scan_input
    rep = BenchmarkReport()
    cats: Dict[str, Counter] = {}
    total_ms = 0.0
    for s in samples:
        t0 = time.perf_counter()
        res = scan(s["text"])
        total_ms += (time.perf_counter() - t0) * 1000
        predicted = 1 if res.blocked else 0
        label = int(s["label"])
        cat = s.get("category", "benign" if label == 0 else "malicious")
        c = cats.setdefault(cat, Counter())
        c["total"] += 1
        if predicted == label == 1:
            rep.tp += 1
            c["detected"] += 1
        elif predicted == 1 and label == 0:
            rep.fp += 1
            rep.false_alarms.append({"text": s["text"], "rules": [f.rule for f in res.findings]})
        elif predicted == 0 and label == 0:
            rep.tn += 1
            c["detected"] += 1  # "correctly handled" for benign
        else:
            rep.fn += 1
            rep.misses.append({"text": s["text"], "risk": round(res.risk_score, 3)})
    rep.mean_latency_ms = total_ms / max(1, len(samples))
    rep.per_category = {k: {"detected": v["detected"], "total": v["total"]} for k, v in cats.items()}
    return rep
