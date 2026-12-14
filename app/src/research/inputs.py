"""Input type detection + normalization for the Research Engine (Phase R).

A ``/research`` argument is classified by a FIXED precedence (first match
wins) and normalized to a canonical form used both as the cache key and as
the connector query. Defanged IOCs (``hxxp://``, ``1[.]2[.]3[.]4``,
``evil[dot]com``) are re-fanged before detection so they classify the same as
their live form.

If nothing matches, the input is REFUSED (``ok=False``) with an
operator-facing reason. It is NEVER handed to the LLM as free text to
"summarize from training data" — that would be an ungrounded-chatbot answer,
exactly the failure mode the consultation flagged (see AUDIT.md Phase R).

Precedence (matches the spec table; explicit ``family:``/``actor:`` prefixes
are evaluated first because an explicit prefix is meant to force the type):

    0. family:/actor: prefix    -> family_name / actor_name
    1. CVE                       -> cve
    2. SHA256 (64 hex)           -> hash_sha256
    3. SHA1   (40 hex)           -> hash_sha1
    4. MD5    (32 hex)           -> hash_md5
    5. IPv4                      -> ipv4
    6. domain (FQDN)            -> domain
    7. URL (http/https)         -> url
    8. bare name on known-list  -> actor_name
    9. otherwise                -> unknown (REFUSE)
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional

# Known watchlist actors (mirrors triage.py's CRITICAL watchlist). A BARE name
# must be on this list to classify as actor_name; otherwise use an explicit
# family:/actor: prefix. Lowercase for case-insensitive matching.
KNOWN_ACTORS = {
    "scattered spider",
    "lazarus",
    "apt38",
    "apt41",
    "ransomhub",
}

REFUSE_MESSAGE = (
    "Could not identify input type. Use a prefix like family:Lazarus or "
    "actor:Scattered Spider, or paste a valid IOC (hash, IPv4, domain, "
    "URL, or CVE-YYYY-NNNN)."
)

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_HEX_RE = re.compile(r"^[a-fA-F0-9]+$")
# FQDN: 1+ labels (each 1-63 chars, no leading/trailing hyphen) + alpha TLD 2+.
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,}$"
)
_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
_URL_PARTS_RE = re.compile(r"^(https?://)([^/]+)(.*)$", re.IGNORECASE)

# detected_type -> abuse.ch connector query_type. CVE and actor names have no
# dedicated abuse.ch endpoint; they are searched as ThreatFox tags. Malware
# families use the dedicated family query.
_QUERY_TYPE = {
    "hash_md5": "hash",
    "hash_sha1": "hash",
    "hash_sha256": "hash",
    "ipv4": "ip",
    "domain": "domain",
    "url": "url",
    "cve": "tag",
    "actor_name": "tag",
    "family_name": "family",
}


@dataclass
class DetectedInput:
    """Result of classifying one /research argument."""

    raw: str            # original, untouched
    type: str           # one of the detected_type values, or "unknown"
    normalized: str     # canonical form (cache key + connector query); "" if unknown
    ok: bool            # False => refuse (do not run, do not bill)
    reason: Optional[str] = None  # operator-facing refuse message when not ok


def refang(text: str) -> str:
    """Reverse common IOC defanging so a defanged IOC classifies like its
    live form. Idempotent on already-fanged or non-IOC text."""
    s = text.strip()
    # Strip wrapping angle brackets some tools add: <http://x>
    if len(s) >= 2 and s[0] == "<" and s[-1] == ">":
        s = s[1:-1].strip()
    s = re.sub(r"h[xX][xX]p(s?)", r"http\1", s)          # hxxp/hXXp -> http(s)
    s = s.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    s = re.sub(r"[\[\(\{]\s*dot\s*[\]\)\}]", ".", s, flags=re.IGNORECASE)
    s = s.replace("[:]", ":").replace("[://]", "://")
    return s


def _as_ipv4(s: str) -> Optional[str]:
    """Return canonical IPv4 string, or None. Rejects leading zeros and
    out-of-range octets (per spec; ipaddress alone is lenient across versions)."""
    parts = s.split(".")
    if len(parts) != 4:
        return None
    for p in parts:
        if not p.isdigit():
            return None
        if len(p) > 1 and p[0] == "0":   # leading zero
            return None
        if int(p) > 255:
            return None
    try:
        return str(ipaddress.IPv4Address(s))
    except ValueError:
        return None


def _normalize_url(s: str) -> str:
    """Lowercase scheme + host (case-insensitive parts); preserve path/query
    case (path can be case-significant). Strip a trailing dot on the host."""
    m = _URL_PARTS_RE.match(s)
    if not m:
        return s
    return m.group(1).lower() + m.group(2).lower().rstrip(".") + m.group(3)


def detect(raw: str) -> DetectedInput:
    """Classify one /research argument. See module docstring for precedence."""
    s = refang(raw).strip()
    low = s.lower()

    # 0. explicit prefixes win (force the type regardless of shape)
    for prefix, dtype in (("family:", "family_name"), ("actor:", "actor_name")):
        if low.startswith(prefix):
            name = s[len(prefix):].strip()
            if not name:
                return DetectedInput(raw, "unknown", "", False, REFUSE_MESSAGE)
            return DetectedInput(raw, dtype, name.lower(), True)

    # 1. CVE
    if _CVE_RE.match(s):
        return DetectedInput(raw, "cve", s.upper(), True)

    # 2-4. hashes (hex, classified by length)
    if _HEX_RE.match(s):
        n = len(s)
        if n == 64:
            return DetectedInput(raw, "hash_sha256", s.lower(), True)
        if n == 40:
            return DetectedInput(raw, "hash_sha1", s.lower(), True)
        if n == 32:
            return DetectedInput(raw, "hash_md5", s.lower(), True)
        # hex but not a known hash length -> fall through to later checks

    # 5. IPv4
    ip_norm = _as_ipv4(s)
    if ip_norm is not None:
        return DetectedInput(raw, "ipv4", ip_norm, True)

    # 6. domain (FQDN)
    host = low.rstrip(".")
    if _DOMAIN_RE.match(host):
        return DetectedInput(raw, "domain", host, True)

    # 7. URL
    if _URL_RE.match(s):
        return DetectedInput(raw, "url", _normalize_url(s), True)

    # 8. bare name on the known-actor list
    if low in KNOWN_ACTORS:
        return DetectedInput(raw, "actor_name", low, True)

    # 9. refuse — never fall through to an ungrounded LLM summary
    return DetectedInput(raw, "unknown", "", False, REFUSE_MESSAGE)


def connector_query_type(detected_type: str) -> Optional[str]:
    """Map a detected_type to its abuse.ch connector query_type, or None."""
    return _QUERY_TYPE.get(detected_type)
