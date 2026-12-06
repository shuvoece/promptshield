"""Detects injection payloads hidden inside encodings (base64, hex, URL-encoding)."""

from __future__ import annotations

import base64
import binascii
import re
from typing import List
from urllib.parse import unquote

from ..models import Finding, Severity
from .base import Detector
from .injection import InjectionDetector

_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){12,}\b")
_URLENC = re.compile(r"(?:%[0-9a-fA-F]{2}){6,}")


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    return sum(c.isprintable() or c in "\n\t" for c in s) / len(s)


class EncodedPayloadDetector(Detector):
    """Decodes suspicious blobs and re-scans them with the injection detector."""

    name = "encoding"

    def __init__(self, inner: InjectionDetector | None = None, max_blobs: int = 20):
        self.inner = inner or InjectionDetector()
        self.max_blobs = max_blobs

    def _decode_candidates(self, text: str):
        for m in list(_B64.finditer(text))[: self.max_blobs]:
            blob = m.group(0)
            try:
                decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            yield "base64", m, decoded
        for m in list(_HEX.finditer(text))[: self.max_blobs]:
            try:
                decoded = bytes.fromhex(m.group(0)).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                continue
            yield "hex", m, decoded
        for m in list(_URLENC.finditer(text))[: self.max_blobs]:
            yield "url", m, unquote(m.group(0))

    def scan(self, text: str) -> List[Finding]:
        findings: List[Finding] = []
        for kind, m, decoded in self._decode_candidates(text):
            if _printable_ratio(decoded) < 0.9 or len(decoded.strip()) < 8:
                continue
            inner = self.inner.scan(decoded)
            if not inner:
                continue
            top = max(inner, key=lambda f: f.score)
            findings.append(
                Finding(
                    detector=self.name,
                    rule=f"encoded.{kind}",
                    severity=Severity.CRITICAL if top.score >= 0.7 else Severity.HIGH,
                    message=f"{kind} payload decodes to: {top.message.lower()}",
                    score=min(1.0, top.score + 0.1),  # hiding it is itself suspicious
                    span=(m.start(), m.end()),
                    match=decoded[:120],
                    metadata={"category": "obfuscation", "inner_rule": top.rule},
                )
            )
        return findings
