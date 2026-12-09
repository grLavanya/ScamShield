"""Text normalization, homoglyph folding, and contact extraction."""

import re
import unicodedata
from dataclasses import dataclass

# Map common Cyrillic and Greek lookalike characters to ASCII equivalents
HOMOGLYPH_MAP: dict[str, str] = {
    "\u0430": "a",
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0443": "y",
    "\u0445": "x",
    "\u0456": "i",
    "\u0455": "s",
    "\u03bf": "o",
    "\u03b1": "a",
    "\u03b5": "e",
}

# Zero-width and invisible formatting characters used to evade filters
ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")

# Collapse runs of whitespace into single spaces
WHITESPACE_RE = re.compile(r"\s+")

# Match Indian 10-digit mobile numbers with optional +91 or 0 prefix
INDIAN_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?91[\s\-]?|0)?([6-9]\d{9})(?!\d)"
)

# Match standard email addresses in message bodies
EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
)

# Match explicit HTTP/HTTPS links and bare domains with paths or known TLDs
URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"']+"
    r"|\b(?:[a-zA-Z0-9\-]+\.)+"
    r"(?:com|in|org|net|co\.in|org\.in|gov\.in|nic\.in|xyz|top|club|"
    r"info|online|site|click|link|ly|gl|me|io|cc|tk|ml|ga|cf|live|vip)"
    r"(?:/[^\s<>\"']*)?",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class NormalizedText:
    """Container holding cleaned text and extracted contact artifacts."""

    raw: str
    cleaned: str
    lowered: str
    phones: list[str]
    emails: list[str]
    urls: list[str]


def fold_homoglyphs(text: str) -> str:
    """Normalize Unicode compatibility forms and replace lookalike glyphs."""
    # Convert fancy Unicode variants such as full-width letters to standard form
    normalized = unicodedata.normalize("NFKC", text)
    # Remove invisible zero-width characters inserted between letters
    stripped = ZERO_WIDTH_RE.sub("", normalized)
    # Replace Cyrillic or Greek homoglyphs character by character
    folded_chars = [HOMOGLYPH_MAP.get(ch, ch) for ch in stripped]
    return "".join(folded_chars)


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    """Return unique strings while preserving their first-seen order."""
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def extract_phones(text: str) -> list[str]:
    """Extract unique 10-digit Indian mobile numbers from text."""
    matches = INDIAN_PHONE_RE.findall(text)
    return _dedupe_preserve_order(matches)


def extract_emails(text: str) -> list[str]:
    """Extract unique email addresses from text."""
    matches = EMAIL_RE.findall(text)
    return _dedupe_preserve_order([m.lower() for m in matches])


def extract_urls(text: str) -> list[str]:
    """Extract candidate URLs while stripping trailing punctuation."""
    # Exclude email domains by ignoring matches preceded by '@'
    raw_matches: list[str] = []
    for match in URL_RE.finditer(text):
        start_idx = match.start()
        if start_idx > 0 and text[start_idx - 1] == "@":
            continue
        candidate = match.group(0).rstrip(".,;:!?)\"'")
        if candidate:
            raw_matches.append(candidate)
    return _dedupe_preserve_order(raw_matches)


def normalize_message(text: str) -> NormalizedText:
    """Clean message text and extract phones, emails, and candidate URLs."""
    # Fold homoglyphs and strip invisible evasion characters first
    folded = fold_homoglyphs(text)
    # Collapse irregular whitespace for consistent rule matching
    cleaned = WHITESPACE_RE.sub(" ", folded).strip()
    lowered = cleaned.lower()
    # Extract structured artifacts from the cleaned representation
    phones = extract_phones(cleaned)
    emails = extract_emails(cleaned)
    urls = extract_urls(cleaned)
    return NormalizedText(
        raw=text,
        cleaned=cleaned,
        lowered=lowered,
        phones=phones,
        emails=emails,
        urls=urls,
    )
