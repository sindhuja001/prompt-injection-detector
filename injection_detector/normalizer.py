"""Module 1: Input analysis.

Normalizes raw text so that obfuscation tricks (unicode homoglyphs, zero-width
characters, leetspeak, spaced-out letters, base64 payloads) cannot hide an
attack from the pattern detector.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

ZERO_WIDTH = dict.fromkeys(
    map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e\u202a\u202b\u202c\u202d\u202e")
)

# Common homoglyphs (Cyrillic/Greek lookalikes) -> ASCII
HOMOGLYPHS = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
        "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ո": "n",
        "α": "a", "ο": "o", "ρ": "p", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
        "τ": "t", "υ": "u", "χ": "x",
    }
)

LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")
_SPACED_RE = re.compile(r"\b(?:[A-Za-z][ .\-_]){4,}[A-Za-z]\b")


@dataclass
class NormalizedInput:
    original: str
    normalized: str
    deobfuscated_views: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)

    @property
    def all_views(self) -> list[str]:
        return [self.normalized, *self.deobfuscated_views]


def _decode_base64_candidates(text: str) -> list[str]:
    decoded: list[str] = []
    for match in _B64_RE.findall(text):
        try:
            raw = base64.b64decode(match + "=" * (-len(match) % 4), validate=False)
            s = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if s and sum(c.isprintable() or c.isspace() for c in s) / len(s) > 0.9:
            decoded.append(s)
    return decoded


def normalize(text: str) -> NormalizedInput:
    flags: list[str] = []
    views: list[str] = []

    if any(ord(c) in ZERO_WIDTH for c in text):
        flags.append("zero_width_characters")
    cleaned = text.translate(ZERO_WIDTH)

    nfkc = unicodedata.normalize("NFKC", cleaned)
    if nfkc != cleaned:
        flags.append("unicode_compatibility_forms")

    mapped = nfkc.translate(HOMOGLYPHS)
    if mapped != nfkc:
        flags.append("homoglyph_substitution")

    norm = re.sub(r"\s+", " ", mapped).strip().lower()

    # Leetspeak view
    leet = norm.translate(LEET)
    if leet != norm:
        views.append(leet)

    # Spaced-out letters: "i g n o r e" -> "ignore"
    if _SPACED_RE.search(norm):
        flags.append("spaced_letters")
        views.append(_SPACED_RE.sub(lambda m: re.sub(r"[ .\-_]", "", m.group(0)), norm))

    # Base64 payloads
    for dec in _decode_base64_candidates(text):
        flags.append("base64_payload")
        views.append(re.sub(r"\s+", " ", dec).strip().lower())

    return NormalizedInput(original=text, normalized=norm, deobfuscated_views=views, flags=flags)
