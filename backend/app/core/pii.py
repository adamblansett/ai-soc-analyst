import re
from dataclasses import dataclass

_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "token",
        re.compile(
            r"\b(?:Bearer|Token|ApiKey|Secret)\s*[:=]?\s*[A-Za-z0-9._-]{12,}\b",
            re.IGNORECASE,
        ),
        "[REDACTED_TOKEN]",
    ),
    (
        "ipv4",
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
            r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
        ),
        "[REDACTED_IP]",
    ),
    (
        "ssn",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED_SSN]",
    ),
)


@dataclass(frozen=True)
class RedactionResult:
    """Result of deterministic PII/secret scrubbing prior to outbound cloud LLM calls."""

    redacted_text: str
    redactions_count: int
    categories: list[str]


def redact_pii(text: str) -> RedactionResult:
    """Scrub emails, IPv4 addresses, tokens, and SSNs from outbound cloud prompts."""
    if not text:
        return RedactionResult(redacted_text=text, redactions_count=0, categories=[])

    scrubbed = text
    total_count = 0
    found_categories: list[str] = []

    for category, pattern, replacement in _PATTERNS:
        scrubbed, count = pattern.subn(replacement, scrubbed)
        if count > 0:
            total_count += count
            found_categories.append(category)

    return RedactionResult(
        redacted_text=scrubbed,
        redactions_count=total_count,
        categories=sorted(found_categories),
    )
