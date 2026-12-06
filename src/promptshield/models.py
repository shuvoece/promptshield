"""Core data models shared by every detector and the Shield facade."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def weight(self) -> float:
        return {"low": 0.25, "medium": 0.5, "high": 0.8, "critical": 1.0}[self.value]


class Action(str, Enum):
    ALLOW = "allow"
    REDACT = "redact"
    BLOCK = "block"


@dataclass
class Finding:
    """A single issue raised by a detector."""

    detector: str
    rule: str
    severity: Severity
    message: str
    score: float
    span: Optional[tuple] = None  # (start, end) in the scanned text
    match: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "detector": self.detector,
            "rule": self.rule,
            "severity": self.severity.value,
            "message": self.message,
            "score": round(self.score, 3),
            "span": list(self.span) if self.span else None,
            "match": self.match,
            "metadata": self.metadata,
        }


@dataclass
class ScanResult:
    """Aggregated verdict for one piece of text."""

    action: Action
    risk_score: float
    findings: List[Finding] = field(default_factory=list)
    sanitized_text: Optional[str] = None
    direction: str = "input"

    @property
    def blocked(self) -> bool:
        return self.action == Action.BLOCK

    @property
    def safe(self) -> bool:
        return self.action == Action.ALLOW

    def to_dict(self) -> Dict[str, Any]:
        return {
            "direction": self.direction,
            "action": self.action.value,
            "risk_score": round(self.risk_score, 3),
            "findings": [f.to_dict() for f in self.findings],
            "sanitized_text": self.sanitized_text,
        }


@dataclass
class ToolCallDecision:
    allowed: bool
    tool: str
    reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"allowed": self.allowed, "tool": self.tool, "reasons": self.reasons}
