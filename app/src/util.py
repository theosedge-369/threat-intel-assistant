"""Small shared helpers for Build 1."""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone


def now_iso() -> str:
    """Current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def sha256_hex(text: str) -> str:
    """SHA-256 hex digest of a string."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalized_signature(title: str) -> str:
    """Deterministic dedup signature: hash of the normalized title.

    Normalization lowercases, strips non-alphanumerics, and collapses
    whitespace, so cosmetically-different reposts of the same headline
    produce the same signature.
    """
    norm = re.sub(r"[^a-z0-9 ]", "", title.lower())
    norm = re.sub(r"\s+", " ", norm).strip()
    return sha256_hex(norm)
