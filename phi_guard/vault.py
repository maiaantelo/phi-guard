"""Reversible pseudonymization of PHI for one conversation.

PHI is replaced with tokens such as <NAME_3f9a1c> before text reaches the
model. Tokens come from an HMAC keyed per session, so the same value always
maps to the same token inside a session (the model can still reason about
"the same patient"), while a token reveals nothing about the original value
and differs across sessions. The vault lives in memory only.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets

from .phi import Finding, detect

TOKEN_RE = re.compile(r"<([A-Z0-9_]+)_([0-9a-f]{6})>")


def _sweep_repeats(text: str, findings: list[Finding]) -> list[Finding]:
    """Once a value is known to be PHI, redact every other place it appears.

    Name detection needs context ("Patient ...", "Mr. ..."), so a name found
    once would otherwise leak where it appears again without that context.
    """
    taken = list(findings)
    for f in findings:
        for m in re.finditer(rf"(?<!\w){re.escape(f.text)}(?!\w)", text):
            extra = Finding(f.kind, m.start(), m.end(), f.text, f.confidence)
            if not any(extra.overlaps(t) for t in taken):
                taken.append(extra)
    return sorted(taken, key=lambda x: x.start)


class Vault:
    """Map PHI values to tokens and back for a single session."""

    def __init__(self, key: bytes | None = None):
        self._key = key or secrets.token_bytes(32)
        self._forward: dict[tuple[str, str], str] = {}
        self._reverse: dict[str, str] = {}

    def token_for(self, kind: str, value: str) -> str:
        """Return the stable token for a value, creating it on first use."""
        normalized = " ".join(value.split()).lower()
        cache_key = (kind, normalized)
        if cache_key not in self._forward:
            digest = hmac.new(self._key, f"{kind}:{normalized}".encode(), hashlib.sha256).hexdigest()[:6]
            token = f"<{kind}_{digest}>"
            self._forward[cache_key] = token
            self._reverse[token] = value
        return self._forward[cache_key]

    def redact(self, text: str, findings: list[Finding] | None = None) -> tuple[str, list[Finding]]:
        """Replace every finding with its token; return new text and findings."""
        findings = detect(text) if findings is None else findings
        findings = _sweep_repeats(text, findings)
        out, cursor = [], 0
        for f in findings:
            out.append(text[cursor:f.start])
            out.append(self.token_for(f.kind, f.text))
            cursor = f.end
        out.append(text[cursor:])
        return "".join(out), findings

    def rehydrate(self, text: str) -> str:
        """Put original values back for tokens this vault issued."""
        return TOKEN_RE.sub(lambda m: self._reverse.get(m.group(), m.group()), text)

    def known_values(self) -> set[str]:
        """Original values the user supplied in this session."""
        return {v.lower() for v in self._reverse.values()}

    def __len__(self) -> int:
        return len(self._reverse)
