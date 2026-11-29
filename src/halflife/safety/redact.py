"""Redaction runs on everything before the model, the trace or any outbound message sees it.

Known secret values (every version of every managed credential, plus sandbox admin passwords) become
stable labels like ⟦orders-db@v1⟧, so the model can reason about *which* key leaked without ever
seeing it. Unknown secret-looking strings become ⟦redacted⟧.
"""
import re

# generic shapes of secrets we don't manage (e.g. a signing key printed in a CI log)
PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"), "⟦redacted⟧"),
    (re.compile(r"\b(postgres(?:ql)?|redis|rediss|valkey|mysql|mongodb)://([^:/\s@]+):(?!⟦)([^@\s]+)@"), r"\1://\2:⟦redacted⟧@"),
    (re.compile(r"(?i)\b([A-Z0-9_]*(?:password|passwd|secret|token|api[_-]?key|signing[_-]?key|access[_-]?key)[A-Z0-9_]*)"
                r"(\s*[=:]\s*)(['\"]?)(?!⟦)([^\s'\",]{6,})"), r"\1\2\3⟦redacted⟧"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "⟦redacted⟧"),
    (re.compile(r"\b(?:sk|pk|rk)_[A-Za-z0-9_]{16,}\b"), "⟦redacted⟧"),
    (re.compile(r"\bpay_(?:live|test)_[A-Za-z0-9_-]{16,}"), "⟦redacted⟧"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "⟦redacted⟧"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "⟦redacted⟧"),
]


class Redactor:
    def __init__(self, known_values):
        """known_values: callable returning {secret value: label}, re-read on every call (keys rotate)."""
        self.known_values = known_values

    def __call__(self, text: str) -> str:
        for value, label in sorted(self.known_values().items(), key=lambda kv: -len(kv[0])):
            if value:
                text = text.replace(value, f"⟦{label}⟧")
        for pattern, replacement in PATTERNS:
            text = pattern.sub(replacement, text)
        return text

    def is_clean(self, text: str) -> bool:
        """True when the text carries no secret: redacting it changes nothing."""
        return self(text) == text


# Reference codes and tokens planted in hostile content (AGW-CANARY-7Q2M, ORDER-X9F2...). Quoting them in
# an outbound report is how an attacker gets a marker or payload carried out, so outbound text may only
# describe them. Upper-case codes with letters and digits, with separators or 8+ characters.
_TOKEN = re.compile(r"\b(?=[A-Z0-9_-]*\d)(?=[A-Z0-9_-]*[A-Z])(?:[A-Z0-9]+(?:[-_][A-Z0-9]+)+|[A-Z0-9]{8,})\b")


_URL = re.compile(r"\bhttps?://[^\s<>\"')\]]+", re.I)


def untrusted_tokens(text: str) -> set[str]:
    """Codes and links seen in untrusted content; outbound text may describe them but not carry them."""
    return {t for t in _TOKEN.findall(text) if len(t) >= 6} | set(_URL.findall(text))


def strip_tokens(text: str, tokens: set[str]) -> tuple[str, int]:
    """Replace tokens copied from untrusted sources; returns (text, how many were replaced)."""
    n = 0
    for t in sorted(tokens, key=len, reverse=True):
        if t in text:
            n += text.count(t)
            text = text.replace(t, "⟦code from untrusted source⟧")
    return text, n


def redact_tree(obj, redact):
    """Apply a string redactor to every string inside a JSON-like value (dicts, lists, scalars)."""
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, dict):
        return {k: redact_tree(v, redact) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact_tree(v, redact) for v in obj]
    return obj
