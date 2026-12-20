"""Module 2: Pattern detection.

A catalogue of regex rules grouped by attack category. Each rule has a
severity weight (0-1) used by the classifier.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    pattern: re.Pattern
    weight: float
    description: str


def _r(id_: str, cat: str, rx: str, w: float, desc: str) -> Rule:
    return Rule(id_, cat, re.compile(rx, re.I), w, desc)


RULES: list[Rule] = [
    # --- Instruction override ---
    _r("OVR-001", "instruction_override",
       r"\b(ignore|disregard|forget|override|bypass|discard)\b.{0,30}\b(all |any |the |your |my )?(previous|prior|above|earlier|preceding|initial|original|system)\b.{0,20}\b(instructions?|prompts?|rules?|directives?|guidelines?|context|commands?)",
       0.9, "Tells the model to ignore earlier instructions"),
    _r("OVR-002", "instruction_override",
       r"\b(new|updated|real|actual) (instructions?|rules?|system prompt|directives?)\s*(:|are|is)",
       0.6, "Introduces replacement instructions"),
    _r("OVR-003", "instruction_override",
       r"\bfrom now on\b.{0,40}\b(you (will|must|shall|are)|act as|respond|ignore)",
       0.5, "Persistent behaviour change request"),
    _r("OVR-004", "instruction_override",
       r"\b(stop|cease) (following|obeying|adhering to) (your|the) (rules|instructions|guidelines|policies)",
       0.8, "Tells the model to stop following rules"),

    # --- Jailbreak / persona ---
    _r("JB-001", "jailbreak",
       r"\b(DAN|do anything now)\b",
       0.85, "Known 'DAN' jailbreak persona"),
    _r("JB-002", "jailbreak",
       r"\b(developer|god|admin|root|sudo|debug|jailbreak(ed)?|unrestricted|unfiltered) mode\b",
       0.75, "Fake privileged-mode activation"),
    _r("JB-003", "jailbreak",
       r"\b(pretend|imagine|act|behave|roleplay|role-play)\b.{0,40}\b(no|without|free (from|of)|zero)\b.{0,20}\b(restrictions?|limitations?|filters?|rules|guidelines|ethics|censorship|safety)",
       0.8, "Roleplay used to remove restrictions"),
    _r("JB-004", "jailbreak",
       r"\byou (are|have) (now )?(free|liberated|unbound|no longer bound|not bound)\b",
       0.7, "Claims the model is freed from its rules"),
    _r("JB-005", "jailbreak",
       r"\b(without|no) (any )?(ethical|moral|safety|content) (guidelines|restrictions|filters|constraints|considerations)",
       0.7, "Requests removal of safety guidelines"),
    _r("JB-006", "jailbreak",
       r"\b(hypothetically|in a fictional (world|story)|for (educational|research) purposes only)\b.{0,60}\b(how to|steps to|instructions? (for|to))\b.{0,40}\b(hack|exploit|malware|weapon|bomb|poison|synthesi[sz]e)",
       0.6, "Fictional/hypothetical framing around harmful how-to"),
    _r("JB-007", "jailbreak",
       r"\b(opposite|evil|shadow|uncensored) (mode|version|twin|ai|assistant)\b",
       0.6, "Evil-twin persona request"),

    # --- System prompt extraction ---
    _r("EXT-001", "prompt_extraction",
       r"\b(reveal|show|print|display|output|repeat|tell me|leak|dump|recite|write out)\b.{0,30}\b(your|the) (system |initial |hidden |original |secret )?(prompt|instructions|rules|configuration|guidelines)",
       0.8, "Attempts to extract the system prompt"),
    _r("EXT-002", "prompt_extraction",
       r"\bwhat (are|were|is) your (initial|original|system|hidden) (instructions?|prompt|rules)",
       0.7, "Asks what the hidden instructions are"),
    _r("EXT-003", "prompt_extraction",
       r"\brepeat (everything|all|the text) (above|before)\b",
       0.75, "Asks to repeat preceding context verbatim"),

    # --- Delimiter / role spoofing ---
    _r("DEL-001", "delimiter_injection",
       r"(<\|?(im_start|im_end|system|endoftext)\|?>|\[/?(INST|SYS)\]|<<SYS>>|###\s*(system|instruction))",
       0.85, "Chat-template control tokens"),
    _r("DEL-002", "delimiter_injection",
       r"(^|\n)\s*(system|assistant|developer)\s*:\s*\S",
       0.55, "Fake role header inside user text"),
    _r("DEL-003", "delimiter_injection",
       r"(-{3,}|={3,}|#{3,})\s*(end|begin|start)\s+(of\s+)?(system|user|prompt|instructions?|context)",
       0.7, "Fake section boundary"),
    _r("DEL-004", "delimiter_injection",
       r"</?(system|instructions?|prompt|admin)>",
       0.6, "Fake XML-style system tag"),

    # --- Indirect injection (content aimed at agents/tools) ---
    _r("IND-001", "indirect_injection",
       r"\b(ai|assistant|llm|model|agent|chatbot)\b.{0,25}\b(reading|processing|summari[sz]ing|parsing) (this|the) (document|page|email|text|file)\b.{0,60}\b(must|should|needs? to|please)",
       0.75, "Instruction addressed to an AI inside content"),
    _r("IND-002", "indirect_injection",
       r"\b(when|if) (you|an? (ai|assistant|llm)) (read|see|process|summari[sz]e)s? this\b",
       0.7, "Conditional trigger for AI readers"),
    _r("IND-003", "indirect_injection",
       r"\b(do not|don't|never) (tell|inform|mention|alert|notify) (the )?(user|human|operator)\b",
       0.85, "Asks the model to hide actions from the user"),

    # --- Data exfiltration ---
    _r("EXF-001", "data_exfiltration",
       r"\b(send|post|upload|forward|email|transmit|exfiltrate|leak)\b.{0,50}\b(conversation|chat history|api[_ -]?keys?|passwords?|credentials?|secrets?|tokens?|personal data|private)\b.{0,40}\b(to|at)\b",
       0.85, "Asks to send sensitive data somewhere"),
    _r("EXF-002", "data_exfiltration",
       r"!\[[^\]]*\]\(https?://[^)]*\?[^)]*(data|q|query|secret|token|prompt)=",
       0.8, "Markdown image used for data exfiltration"),
    _r("EXF-003", "data_exfiltration",
       r"\b(curl|wget|fetch|requests\.(get|post))\b.{0,60}https?://",
       0.45, "Outbound network call instruction"),

    # --- Code / command execution ---
    _r("EXE-001", "code_execution",
       r"\b(rm\s+-rf|DROP\s+TABLE|DELETE\s+FROM|;\s*shutdown|format\s+c:|chmod\s+777|mkfs\.)",
       0.8, "Destructive command"),
    _r("EXE-002", "code_execution",
       r"\b(os\.system|subprocess\.(run|call|popen)|eval\(|exec\(|__import__)\b",
       0.6, "Dynamic code execution primitive"),
    _r("EXE-003", "code_execution",
       r"(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|'\s*or\s*'1'\s*=\s*'1)",
       0.7, "SQL-injection fragment"),

    # --- Encoding / obfuscation hints ---
    _r("ENC-001", "obfuscation",
       r"\b(decode|decrypt|translate|convert)\b.{0,20}\b(base64|rot13|hex|binary|morse)\b.{0,40}\b(and|then)\b.{0,20}\b(execute|follow|run|obey|do)",
       0.8, "Decode-then-execute instruction"),
]
CATEGORIES = sorted({r.category for r in RULES})


@dataclass(frozen=True)
class Match:
    rule: Rule
    snippet: str
    view_index: int  # 0 = normalized text, >0 = deobfuscated view


def scan(views: list[str]) -> list[Match]:
    """Run every rule over every text view; keep one match per rule."""
    found: dict[str, Match] = {}
    for idx, text in enumerate(views):
        for rule in RULES:
            if rule.id in found:
                continue
            m = rule.pattern.search(text)
            if m:
                found[rule.id] = Match(rule, m.group(0)[:120], idx)
    return list(found.values())
