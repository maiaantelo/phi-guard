"""PHI detection based on the HIPAA Safe Harbor identifier list (45 CFR 164.514(b)(2)).

Each detector returns Findings with a type, the matched span and a confidence.
Detectors that have a checksum (SSN rules, Luhn for card numbers and NPIs)
use it to cut false positives instead of trusting the regex alone.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    """One piece of protected health information found in text."""

    kind: str
    start: int
    end: int
    text: str
    confidence: float

    def overlaps(self, other: "Finding") -> bool:
        return self.start < other.end and other.start < self.end


# ---------------------------------------------------------------- validators

def luhn_ok(digits: str) -> bool:
    """Return True when a digit string passes the Luhn checksum."""
    total, parity = 0, len(digits) % 2
    for i, ch in enumerate(digits):
        d = int(ch)
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def ssn_ok(area: str, group: str, serial: str) -> bool:
    """Apply SSA rules: area not 000, 666 or 9xx; group and serial not all zeros."""
    return area not in {"000", "666"} and not area.startswith("9") and group != "00" and serial != "0000"


def npi_ok(npi: str) -> bool:
    """NPIs use Luhn with the 80840 health-industry prefix."""
    return len(npi) == 10 and luhn_ok("80840" + npi)


# ---------------------------------------------------------------- patterns

_NAME = r"[A-Z](?:[a-z]+(?:[A-Z][a-z]+)?|'[A-Z][a-z]+)(?:-[A-Z][a-z]+)?"  # Ann, McKay, O'Brien, Smith-Jones
_FULL_NAME = rf"{_NAME}(?:\s+[A-Z]\.)?(?:\s+{_NAME}){{1,2}}"
_MONTHS = r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)"

PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    ("EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"), 0.99),
    ("URL", re.compile(r"\bhttps?://[^\s<>\"']+", re.I), 0.95),
    ("IP_ADDRESS", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), 0.9),
    ("PHONE", re.compile(r"(?<!\d)(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\d)"), 0.9),
    ("MRN", re.compile(r"\b(?:MRN|medical record(?: number| no\.?)?|chart(?: no\.?| number)?)\s*[:#]?\s*([A-Z]{0,3}\d{5,10})\b", re.I), 0.97),
    ("HEALTH_PLAN_ID", re.compile(r"\b(?:member|policy|subscriber|insurance|plan)\s*(?:id|no\.?|number)\s*[:#]?\s*([A-Z0-9]{6,15})\b", re.I), 0.93),
    ("ACCOUNT_NUMBER", re.compile(r"\b(?:account|acct)\s*(?:no\.?|number|#)?\s*[:#]?\s*(\d{6,17})\b", re.I), 0.9),
    ("DATE", re.compile(rf"\b(?:\d{{1,2}}[/-]\d{{1,2}}[/-](?:\d{{4}}|\d{{2}})|\d{{4}}-\d{{2}}-\d{{2}}|{_MONTHS}\.?\s+\d{{1,2}}(?:st|nd|rd|th)?,?\s+\d{{4}})\b"), 0.85),
    ("ZIP_CODE", re.compile(r"\b(?:zip(?:\s*code)?\s*[:#]?\s*)?(\d{5}(?:-\d{4})?)\b(?=\s*$|[\s,.;)])", re.I), 0.5),
    ("STREET_ADDRESS", re.compile(r"\b\d{1,6}\s+(?:[A-Z][a-z]+\s){1,3}(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Boulevard|Ln|Lane|Dr|Drive|Ct|Court|Way|Pl|Place)\b\.?"), 0.92),
    ("AGE_OVER_89", re.compile(r"\b(9\d|1[0-1]\d)[\s-]*(?:years?|yrs?|y/?o)(?:[\s-]*old)?\b", re.I), 0.9),
    ("NAME", re.compile(rf"\b(?:Mr|Mrs|Ms|Miss|Dr|Prof)\.?\s+({_FULL_NAME}|{_NAME})"), 0.9),
    ("NAME", re.compile(rf"\b(?i:patient|pt|name|client|member|resident|mother|father|son|daughter|wife|husband)\s*(?i:name)?\s*(?i:is|:|-)?\s*({_FULL_NAME})"), 0.88),
    ("NAME", re.compile(rf"\b({_FULL_NAME})\s*,?\s*(?:\(?(?:DOB|MRN|age)\b|was admitted|is a \d)"), 0.85),
]

# Words that look like names after a title case trigger but are not people.
_NOT_NAMES = {"Emergency", "Department", "Hospital", "Patient", "Medicine", "Clinic", "Center", "General", "Note", "Notes", "Discharge"}

# Context words that turn a bare 5-digit number into a likely ZIP code.
_ZIP_CONTEXT = re.compile(r"\b(?:zip|[A-Z]{2}|PA|NY|CA|TX|WI|lives in|address)\b", re.I)

_SSN = re.compile(r"(?<!\d)(\d{3})[- ]?(\d{2})[- ]?(\d{4})(?!\d)")
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_NPI = re.compile(r"\bNPI\s*[:#]?\s*(\d{10})\b", re.I)


def _from_group(match: re.Match[str]) -> tuple[int, int, str]:
    """Use capture group 1 when present so labels like 'MRN:' stay visible."""
    if match.lastindex:
        return match.start(1), match.end(1), match.group(1)
    return match.start(), match.end(), match.group()


def detect(text: str, min_confidence: float = 0.5) -> list[Finding]:
    """Find PHI in text and return non-overlapping findings sorted by position."""
    found: list[Finding] = []

    for kind, pattern, conf in PATTERNS:
        for m in pattern.finditer(text):
            start, end, value = _from_group(m)
            if kind == "NAME" and value.split()[0] in _NOT_NAMES:
                continue
            if kind == "ZIP_CODE":
                window = text[max(0, start - 25):start]
                if not _ZIP_CONTEXT.search(window):
                    continue
                conf = 0.8
            found.append(Finding(kind, start, end, value, conf))

    for m in _SSN.finditer(text):
        dashed = "-" in m.group() or " " in m.group()
        labelled = re.search(r"\b(?:ssn|social security)\b", text[max(0, m.start() - 30):m.start()], re.I)
        if ssn_ok(*m.groups()) and (dashed or labelled):
            found.append(Finding("SSN", m.start(), m.end(), m.group(), 0.97 if labelled else 0.9))

    for m in _CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and luhn_ok(digits):
            found.append(Finding("PAYMENT_CARD", m.start(), m.end(), m.group().strip(), 0.95))

    for m in _NPI.finditer(text):
        if npi_ok(m.group(1)):
            found.append(Finding("NPI", m.start(1), m.end(1), m.group(1), 0.98))

    return _resolve_overlaps([f for f in found if f.confidence >= min_confidence])


def _resolve_overlaps(findings: list[Finding]) -> list[Finding]:
    """Keep the most confident (then longest) finding where spans overlap."""
    ranked = sorted(findings, key=lambda f: (-f.confidence, -(f.end - f.start)))
    kept: list[Finding] = []
    for f in ranked:
        if not any(f.overlaps(k) for k in kept):
            kept.append(f)
    return sorted(kept, key=lambda f: f.start)
