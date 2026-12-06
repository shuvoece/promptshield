"""Text normalization used before pattern matching.

Attackers routinely obfuscate payloads with zero-width characters, Unicode
look-alikes, odd spacing or leetspeak. We normalize to a canonical form so a
single rule catches many variants. Spans reported by detectors refer to the
*normalized* text.
"""

from __future__ import annotations

import re
import unicodedata

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­᠎"), None)

# A small set of common confusables (Cyrillic / Greek letters that look Latin).
CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
        "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l",
        "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
        "Ι": "I", "І": "I", "Ј": "J", "Ѕ": "S", "К": "K", "М": "M", "Н": "H", "В": "B", "Ο": "O", "Α": "A", "Β": "B", "Ε": "E", "Κ": "K", "Μ": "M",
        "Ν": "N", "Τ": "T", "Υ": "Y", "Ζ": "Z", "ο": "o", "ν": "v",
    }
)

LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

_WS = re.compile(r"\s+")
# "i g n o r e" -> "ignore" (letters separated by single spaces/dots/dashes)
_SPACED = re.compile(r"\b(?:[a-z][ .\-_*]){3,}[a-z]\b")


def _collapse_spaced(match: re.Match) -> str:
    return re.sub(r"[ .\-_*]", "", match.group(0))


def normalize(text: str, leetspeak: bool = False) -> str:
    """Return a canonical, lower-cased version of ``text`` for matching."""
    t = unicodedata.normalize("NFKC", text)
    t = t.translate(ZERO_WIDTH).translate(CONFUSABLES)
    t = t.lower()
    if leetspeak:
        t = t.translate(LEET)
    t = _SPACED.sub(_collapse_spaced, t)
    t = _WS.sub(" ", t)
    return t.strip()


def has_invisible_chars(text: str) -> bool:
    return any(ord(c) in ZERO_WIDTH for c in text) or any(
        unicodedata.category(c) == "Cf" and c not in "\n\t" for c in text
    )


def has_confusables(text: str) -> bool:
    return text != text.translate(CONFUSABLES)
