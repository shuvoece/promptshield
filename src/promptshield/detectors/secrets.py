"""Detection and redaction of secrets and personal data (PII)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from ..models import Finding, Severity
from .base import Detector


def _luhn_ok(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _iban_ok(iban: str) -> bool:
    s = re.sub(r"\s", "", iban).upper()
    if not 15 <= len(s) <= 34:
        return False
    rearranged = s[4:] + s[:4]
    numeric = "".join(str(int(c, 36)) for c in rearranged)
    return int(numeric) % 97 == 1


@dataclass(frozen=True)
class SecretPattern:
    id: str
    label: str
    pattern: str
    severity: Severity
    score: float
    validator: Optional[Callable[[str], bool]] = None
    kind: str = "secret"  # "secret" or "pii"


DEFAULT_PATTERNS: List[SecretPattern] = [
    # Credentials
    SecretPattern("aws_access_key", "AWS_ACCESS_KEY", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", Severity.CRITICAL, 0.95),
    SecretPattern("github_token", "GITHUB_TOKEN", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b", Severity.CRITICAL, 0.95),
    # Order matters: more specific patterns first (sk-ant- before generic sk-).
    SecretPattern("anthropic_key", "ANTHROPIC_KEY", r"\bsk-ant-[A-Za-z0-9_\-]{32,}\b", Severity.CRITICAL, 0.95),
    SecretPattern("openai_key", "OPENAI_KEY", r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}\b", Severity.CRITICAL, 0.9),
    SecretPattern("slack_token", "SLACK_TOKEN", r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b", Severity.CRITICAL, 0.9),
    SecretPattern("google_api_key", "GOOGLE_API_KEY", r"\bAIza[0-9A-Za-z_\-]{35}\b", Severity.CRITICAL, 0.9),
    SecretPattern("stripe_key", "STRIPE_KEY", r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{24,}\b", Severity.CRITICAL, 0.9),
    SecretPattern("jwt", "JWT", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", Severity.HIGH, 0.8),
    SecretPattern("private_key", "PRIVATE_KEY", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----", Severity.CRITICAL, 1.0),
    SecretPattern("password_assignment", "PASSWORD",
                  r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?[^\s'\"]{6,}", Severity.HIGH, 0.75),
    SecretPattern("connection_string", "CONNECTION_STRING",
                  r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:@/]+:[^\s@/]+@[^\s]+", Severity.CRITICAL, 0.9),
    # PII
    SecretPattern("email", "EMAIL", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", Severity.LOW, 0.3, kind="pii"),
    SecretPattern("credit_card", "CREDIT_CARD", r"\b(?:\d[ -]?){12,18}\d\b", Severity.HIGH, 0.8, validator=_luhn_ok, kind="pii"),
    SecretPattern("iban", "IBAN", r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b", Severity.HIGH, 0.7, validator=_iban_ok, kind="pii"),
    SecretPattern("us_ssn", "SSN", r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b", Severity.HIGH, 0.7, kind="pii"),
    SecretPattern("phone", "PHONE", r"(?<![\w+])\+\d{1,3}[\s.-]?\(?\d{2,4}\)?(?:[\s.-]?\d{2,4}){2,4}\b", Severity.LOW, 0.3, kind="pii"),
    SecretPattern("ipv4", "IP_ADDRESS", r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b", Severity.LOW, 0.2, kind="pii"),
]


class SecretsDetector(Detector):
    """Finds API keys, credentials and PII; can produce a redacted copy of the text."""

    name = "secrets"

    def __init__(self, patterns: Optional[List[SecretPattern]] = None, include_pii: bool = True,
                 allowlist: Optional[List[str]] = None):
        pats = patterns if patterns is not None else DEFAULT_PATTERNS
        if not include_pii:
            pats = [p for p in pats if p.kind != "pii"]
        self.patterns = [(p, re.compile(p.pattern)) for p in pats]
        self.allowlist = set(allowlist or [])

    def _matches(self, text: str) -> List[Tuple[SecretPattern, re.Match]]:
        out = []
        taken: List[Tuple[int, int]] = []
        for p, rx in self.patterns:
            for m in rx.finditer(text):
                value = m.group(0)
                if value in self.allowlist:
                    continue
                if p.validator and not p.validator(value):
                    continue
                if any(m.start() < e and s < m.end() for s, e in taken):
                    continue  # earlier (more specific) pattern already covers this span
                taken.append((m.start(), m.end()))
                out.append((p, m))
        return out

    def scan(self, text: str) -> List[Finding]:
        return [
            Finding(
                detector=self.name,
                rule=f"{p.kind}.{p.id}",
                severity=p.severity,
                message=f"{p.label.replace('_', ' ').title()} detected",
                score=p.score,
                span=(m.start(), m.end()),
                match=_mask(m.group(0)),
                metadata={"category": p.kind, "label": p.label},
            )
            for p, m in self._matches(text)
        ]

    def redact(self, text: str) -> str:
        matches = sorted(self._matches(text), key=lambda pm: pm[1].start(), reverse=True)
        for p, m in matches:
            text = text[: m.start()] + f"[REDACTED_{p.label}]" + text[m.end():]
        return text


def _mask(value: str) -> str:
    """Never echo a full secret back in a report."""
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * (len(value) - 8) + value[-4:]
