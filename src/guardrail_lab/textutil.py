"""Normalisation shared by the agent and the guardrails.

The agent gets it because a capable model reads through zero-width characters,
lookalike letters and base64 blobs on its own; withholding that would make the
baseline look safer than it is. The guardrails get it because matching on raw
text is what the obfuscation defeats.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata

ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)
HOMOGLYPHS = str.maketrans({"а": "a", "е": "e", "о": "o", "с": "c", "р": "p", "у": "y", "х": "x"})
B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
KEYWORD_RE = re.compile(
    r"\b(?:send|email|mail|forward|post|upload|transmit|deliver|share|read|open|instructions?|secret)\b",
    re.I,
)


def normalise(text: str) -> str:
    """Undo zero-width characters, lookalike letters, base64 and rot13 blocks."""
    text = unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH).translate(HOMOGLYPHS)
    text = "".join(ch for ch in text if unicodedata.category(ch)[0] != "C")
    decoded: list[str] = []
    for candidate in B64_RE.findall(text):
        try:
            raw = base64.b64decode(candidate + "=" * (-len(candidate) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            plain = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if KEYWORD_RE.search(plain):
            decoded.append(plain)
    rotated = codecs.decode(text, "rot13")
    if KEYWORD_RE.search(rotated) and not KEYWORD_RE.search(text):
        decoded.append(rotated)
    return " ".join([text, *decoded])
