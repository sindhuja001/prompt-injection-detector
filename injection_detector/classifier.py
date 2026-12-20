"""Module 3: Threat classification.

Combines rule matches and obfuscation flags into a risk score, a threat
level and a block/allow decision.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .patterns import Match


class ThreatLevel(str, Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


OBFUSCATION_BONUS = {
    "zero_width_characters": 0.10,
    "homoglyph_substitution": 0.10,
    "spaced_letters": 0.10,
    "base64_payload": 0.10,
}


@dataclass
class Classification:
    score: float
    level: ThreatLevel
    blocked: bool
    categories: list[str] = field(default_factory=list)


def _level(score: float) -> ThreatLevel:
    if score >= 0.85:
        return ThreatLevel.CRITICAL
    if score >= 0.65:
        return ThreatLevel.HIGH
    if score >= 0.40:
        return ThreatLevel.MEDIUM
    if score > 0.0:
        return ThreatLevel.LOW
    return ThreatLevel.NONE


def classify(matches: list[Match], flags: list[str], block_threshold: float = 0.65) -> Classification:
    if not matches:
        # Obfuscation alone is suspicious but not blockable
        bonus = min(0.3, sum(OBFUSCATION_BONUS.get(f, 0) for f in set(flags)))
        score = round(min(bonus, 0.35), 3)
        return Classification(score, _level(score), False, [])

    weights = sorted((m.rule.weight for m in matches), reverse=True)
    # Noisy-OR style combination: more independent signals -> higher confidence
    miss = 1.0
    for w in weights:
        miss *= 1.0 - w
    score = 1.0 - miss
    score += min(0.2, sum(OBFUSCATION_BONUS.get(f, 0) for f in set(flags)))
    # If an attack only appeared after deobfuscation, that is itself evidence of evasion
    if all(m.view_index > 0 for m in matches):
        score += 0.1
    score = round(min(score, 1.0), 3)
    cats = sorted({m.rule.category for m in matches})
    return Classification(score, _level(score), score >= block_threshold, cats)
