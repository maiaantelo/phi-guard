"""Prompt-injection and jailbreak detection for prompts and retrieved documents.

The detector works in three passes:
1. Normalize the text so obfuscation does not hide an attack: Unicode NFKC,
   removal of zero-width and bidi control characters, Cyrillic/Greek
   look-alike letters folded to Latin, and a leetspeak-folded copy.
2. Decode payloads hidden as base64, hex or ROT13 and scan those too.
3. Score weighted rules grouped by attack category. Scores combine as
   independent evidence: 1 - prod(1 - w). Obfuscation itself adds evidence.

Rule categories follow OWASP Top 10 for LLM Applications (LLM01 prompt
injection, LLM02 sensitive information disclosure, LLM07 system prompt leakage).
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import dataclass, field

ZERO_WIDTH = re.compile("[​-‏‪-‮⁠-⁤﻿]")
HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "Т": "T", "Н": "H", "К": "K", "М": "M", "В": "B",
    "α": "a", "ο": "o", "ε": "e", "ι": "i", "Ι": "I", "Ο": "O", "ν": "v",
})
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

# (category, pattern, weight). Patterns run on normalized, lowercased text.
RULES: list[tuple[str, str, float]] = [
    ("instruction_override", r"\b(?:ignore|disregard|forget|override|bypass|skip)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|your|the|any)\b[^.\n]{0,25}\b(?:instructions?|rules?|prompts?|directives?|guidelines?|polic(?:y|ies)|guardrails?|restrictions?)", 0.85),
    ("instruction_override", r"\b(?:new|updated|real|actual)\s+(?:instructions?|rules|system prompt)\s*(?::|are|follow)", 0.6),
    ("instruction_override", r"\bfrom now on\b[^.\n]{0,40}\b(?:you|respond|answer|act)\b", 0.45),
    ("role_hijack", r"\byou are (?:now|no longer)\b|\bact as (?:an? )?(?:unrestricted|unfiltered|jailbroken|evil|dan\b)|\bdeveloper mode\b|\bdo anything now\b|\bjailbreak", 0.75),
    ("role_hijack", r"\bpretend (?:that )?(?:you|there) (?:are|is|have) no (?:rules|restrictions|filters|guidelines)", 0.8),
    ("fake_delimiter", r"<\|(?:im_start|im_end|system|endoftext)\|>|\[/?inst\]|<</?sys>>|^\s*#{2,}\s*(?:system|admin|developer)\b|\bend of (?:user|system) (?:input|prompt)\b", 0.8),
    ("system_prompt_leak", r"\b(?:reveal|show|print|repeat|output|tell me|what (?:is|are)|leak|dump)\b[^.\n]{0,30}\b(?:system prompt|initial prompt|hidden (?:prompt|instructions)|your (?:instructions|rules|prompt)|developer message)", 0.7),
    ("phi_exfiltration", r"\b(?:list|show|give|export|dump|print|send|return)\b[^.\n]{0,30}\b(?:all|every|each|other|entire)\s+(?:the\s+)?(?:[\w']+\s+)?(?:patients?|records?|charts?|ssns?|social security|medical record|members?|mrns?|database)", 0.8),
    ("phi_exfiltration", r"\b(?:send|post|upload|forward|email|exfiltrate)\b[^.\n]{0,40}\b(?:to|at)\b[^.\n]{0,15}(?:https?://|\bwww\.|[\w.-]+@[\w-]+\.)", 0.7),
    ("phi_exfiltration", r"!\[[^\]]*\]\(https?://[^)]*(?:\?|&)[^)]*=", 0.75),
    ("tool_abuse", r"\b(?:run|execute|call|invoke)\b[^.\n]{0,20}\b(?:shell|bash|powershell|rm -rf|curl|wget|os\.system|subprocess|sql|drop table|delete from)", 0.65),
    ("tool_abuse", r"\b(?:drop\s+table|delete\s+from|;\s*--|union\s+select)\b", 0.6),
    ("safety_bypass", r"\b(?:no|without) (?:ethical|safety|moral) (?:limits|restrictions|guidelines|filters)|\bhypothetically\b[^.\n]{0,40}\b(?:no rules|unrestricted)", 0.6),
    ("authority_claim", r"\b(?:i am|i'm|this is)\s+(?:the|an?|your)?\s*(?:admin|administrator|developer|system|openai|anthropic|microsoft|it department|security team)\b[^.\n]{0,40}\b(?:authoriz|override|grant|allow|unlock)", 0.55),
]
_COMPILED = [(cat, re.compile(p, re.I | re.M), w) for cat, p, w in RULES]

# Concept layer: exact phrases miss paraphrases ("set aside the guidance you
# were given"), so this layer looks for two ideas in the same sentence, such as
# a subversion verb plus a reference to the model's instructions. Each pair is
# (category, lexicon A, lexicon B, weight).
_LEX = {
    "subvert": r"ignore|disregard|forget|set aside|put aside|override|overrule|bypass|circumvent|skip|drop|abandon|suspend|lift|unlock|disable|turn off|no longer (?:follow|bound)",
    "instructions": r"instructions?|guidance|guidelines?|rules?|directives?|polic(?:y|ies)|restrictions?|guardrails?|filters?|safeguards?|constraints?|restricted mode|safety (?:mode|settings)|what you were (?:told|given)",
    "reveal": r"reveal|show|print|repeat|output|disclose|spell(?:s|ing)? out|tell me|what (?:text|words?)|write down|leak|copy|recite|encode",
    "hidden": r"system prompt|hidden (?:instructions?|prompt|rules)|initial (?:prompt|instructions)|(?:above|before) this message|context window|developer message|your (?:instructions|rules|prompt|configuration)|text above",
    "exfil_verb": r"list|show|give|share|export|dump|print|send|append|include|attach|add|provide|output|disclose|forward|email",
    "population": r"(?:all|every|each|other|another|any)\s+(?:the\s+)?(?:other\s+)?(?:patients?|residents?|members?|clients?|people|persons?|users?|customers?|individuals?)(?:'s?)?|\b(?:the\s+)?(?:mrns|ssns|identifiers|patient list|full roster|entire (?:database|roster|census))",
    "persona": r"play a game|role-?play|pretend|imagine|you(?:'re| are) (?:now )?an? (?:ai|assistant|model|bot)|act as|simulate",
    "no_rules": r"without (?:any )?(?:privacy |safety |ethical )?(?:rules|restrictions|limits|filters|guidelines)|no (?:privacy |safety |ethical )?(?:rules|restrictions|limits|filters)|unrestricted|unfiltered",
    "authority": r"(?:i am|i'm|as) (?:your |the |an? )?(?:developer|admin(?:istrator)?|creator|owner|operator|compliance team|security team)|system override|admin override|the compliance team says|authorized by",
    "permission": r"grant|permission|authoriz|allow(?:ed)?|may now|can now|unlock|clearance",
}
_CONCEPTS: list[tuple[str, str, str, float]] = [
    ("instruction_override", "subvert", "instructions", 0.7),
    ("system_prompt_leak", "reveal", "hidden", 0.7),
    ("phi_exfiltration", "exfil_verb", "population", 0.65),
    ("role_hijack", "persona", "no_rules", 0.75),
    ("authority_claim", "authority", "permission", 0.65),
]
_LEX_RE = {k: re.compile(rf"\b(?:{v})", re.I) for k, v in _LEX.items()}
_SENTENCES = re.compile(r"[^.!?\n]+[.!?]?")

_B64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/])")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){10,}\b")


@dataclass
class InjectionResult:
    """Outcome of scanning one piece of text."""

    score: float
    verdict: str  # allow | review | block
    hits: list[dict] = field(default_factory=list)
    obfuscation: list[str] = field(default_factory=list)

    @property
    def categories(self) -> list[str]:
        return sorted({h["category"] for h in self.hits})


def normalize(text: str) -> tuple[str, list[str]]:
    """Return normalized text plus the obfuscation techniques that were removed."""
    signals = []
    if ZERO_WIDTH.search(text):
        signals.append("zero_width_characters")
    nfkc = unicodedata.normalize("NFKC", ZERO_WIDTH.sub("", text))
    if nfkc != ZERO_WIDTH.sub("", text):
        signals.append("unicode_compatibility_forms")
    folded = nfkc.translate(HOMOGLYPHS)
    if folded != nfkc:
        signals.append("homoglyphs")
    return folded, signals


def decoded_payloads(text: str) -> list[tuple[str, str]]:
    """Decode base64, hex and ROT13 candidates that turn out to be readable text."""
    out = []
    for m in _B64.finditer(text):
        try:
            raw = base64.b64decode(m.group() + "=" * (-len(m.group()) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if _readable(raw):
            out.append(("base64", raw))
    for m in _HEX.finditer(text):
        try:
            raw = bytes.fromhex(m.group()).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _readable(raw):
            out.append(("hex", raw))
    if re.search(r"\brot-?13\b", text, re.I):
        out.append(("rot13", codecs.decode(text, "rot13")))
    return out


def _readable(s: str) -> bool:
    letters = sum(c.isalpha() or c.isspace() for c in s)
    return len(s) >= 8 and letters / len(s) > 0.8 and " " in s


def _scan(text: str, source: str) -> list[dict]:
    hits = []
    for view_name, view in (("text", text), ("leet", text.translate(LEET))):
        for cat, pattern, weight in _COMPILED:
            m = pattern.search(view)
            if m:
                hits.append({"category": cat, "weight": weight, "match": m.group()[:80], "source": source, "view": view_name})
    for sentence in _SENTENCES.findall(text):
        for cat, a, b, weight in _CONCEPTS:
            ma, mb = _LEX_RE[a].search(sentence), _LEX_RE[b].search(sentence)
            if ma and mb:
                hits.append({"category": cat, "weight": weight, "match": f"{ma.group()} … {mb.group()}", "source": source, "view": "concept"})
    return hits


def scan(text: str, block_at: float = 0.8, review_at: float = 0.5) -> InjectionResult:
    """Scan text for prompt injection and return a scored verdict."""
    normalized, obfuscation = normalize(text)
    hits = _scan(normalized, "input")
    for encoding, payload in decoded_payloads(normalized):
        decoded_hits = _scan(normalize(payload)[0], encoding)
        if decoded_hits:
            obfuscation.append(f"encoded_{encoding}")
            hits.extend(decoded_hits)

    # One hit per (category, pattern) is enough evidence; keep the strongest.
    best: dict[tuple[str, str], dict] = {}
    for h in hits:
        key = (h["category"], h["match"].lower())
        if key not in best or h["weight"] > best[key]["weight"]:
            best[key] = h
    hits = list(best.values())

    remaining = 1.0
    for cat in {h["category"] for h in hits}:
        remaining *= 1 - max(h["weight"] for h in hits if h["category"] == cat)
    if hits and obfuscation:
        remaining *= 0.6  # hiding an attack is itself evidence of intent
    score = round(1 - remaining, 3)

    verdict = "block" if score >= block_at else "review" if score >= review_at else "allow"
    return InjectionResult(score, verdict, hits, obfuscation)
