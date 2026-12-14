"""Tests for research.inputs — detection precedence + normalization.

Covers every detected_type, the defang path, ambiguous/edge inputs, the
REFUSE path (the load-bearing "never fall through to an ungrounded LLM
summary" guarantee), and the connector query_type mapping.
"""
from __future__ import annotations

from src.research import inputs
from src.research.inputs import detect


# --- hashes ---------------------------------------------------------------

def test_sha256():
    d = detect("a" * 64)
    assert d.type == "hash_sha256" and d.ok and d.normalized == "a" * 64


def test_sha1():
    d = detect("b" * 40)
    assert d.type == "hash_sha1" and d.ok


def test_md5():
    d = detect("C" * 32)
    assert d.type == "hash_md5" and d.normalized == "c" * 32  # lowercased


def test_uppercase_hash_normalized_lower():
    h = "DEADBEEF" * 8  # 64 hex
    assert detect(h).normalized == h.lower()


def test_hex_wrong_length_refused():
    d = detect("abc123" * 8 + "ab")  # 50 hex chars, not 32/40/64
    assert d.type == "unknown" and not d.ok and d.reason


# --- CVE ------------------------------------------------------------------

def test_cve_uppercased():
    d = detect("cve-2024-3094")
    assert d.type == "cve" and d.normalized == "CVE-2024-3094"


def test_cve_seven_digit():
    assert detect("CVE-2021-4428000").type == "cve"


# --- IPv4 -----------------------------------------------------------------

def test_ipv4():
    d = detect("8.8.8.8")
    assert d.type == "ipv4" and d.normalized == "8.8.8.8"


def test_ipv4_leading_zero_refused():
    assert detect("192.168.001.1").type == "unknown"


def test_ipv4_octet_over_255_refused():
    assert detect("256.1.1.1").type == "unknown"


def test_ipv6_refused_documents_gap():
    # IPv4-only by spec; IPv6 is an explicit gap -> refuse, not crash.
    assert detect("2001:db8::1").ok is False


# --- domain ---------------------------------------------------------------

def test_domain():
    d = detect("Evil-Corp.COM")
    assert d.type == "domain" and d.normalized == "evil-corp.com"


def test_subdomain():
    assert detect("c2.panel.example.co.uk").type == "domain"


def test_domain_trailing_dot_stripped():
    assert detect("example.com.").normalized == "example.com"


def test_single_label_refused():
    assert detect("localhost").ok is False


# --- URL ------------------------------------------------------------------

def test_url_https():
    d = detect("https://Evil.COM/Path/To?q=1")
    # scheme+host lowercased, path/query case preserved
    assert d.type == "url" and d.normalized == "https://evil.com/Path/To?q=1"


def test_url_with_ip_host():
    assert detect("http://1.2.3.4/x").type == "url"


# --- defanging ------------------------------------------------------------

def test_defang_ip():
    assert detect("1[.]2[.]3[.]4").type == "ipv4"


def test_defang_domain_bracket():
    assert detect("evil[.]com").type == "domain"


def test_defang_domain_dot_word():
    assert detect("evil[dot]com").type == "domain"


def test_defang_url_hxxp():
    d = detect("hxxp://evil[.]com/payload")
    assert d.type == "url" and d.normalized == "http://evil.com/payload"


def test_angle_bracket_wrapped():
    assert detect("<https://evil.com>").type == "url"


# --- actor / family prefixes ---------------------------------------------

def test_family_prefix():
    d = detect("family:TrickBot")
    assert d.type == "family_name" and d.normalized == "trickbot"


def test_actor_prefix():
    d = detect("actor:Scattered Spider")
    assert d.type == "actor_name" and d.normalized == "scattered spider"


def test_prefix_empty_refused():
    assert detect("family:").ok is False


def test_prefix_overrides_other_shapes():
    # explicit prefix forces the type even when the payload looks like a CVE
    d = detect("actor:CVE-2024-3094")
    assert d.type == "actor_name" and d.normalized == "cve-2024-3094"


def test_known_actor_bare():
    d = detect("Scattered Spider")
    assert d.type == "actor_name" and d.normalized == "scattered spider"


def test_unknown_actor_bare_refused():
    # a bare name not on the known-list must NOT silently become a query
    assert detect("Fancy Bear").ok is False


# --- refuse / empty -------------------------------------------------------

def test_freetext_refused():
    d = detect("what is the latest ransomware news")
    assert d.type == "unknown" and not d.ok and d.normalized == ""


def test_empty_refused():
    assert detect("").ok is False


def test_whitespace_only_refused():
    assert detect("   ").ok is False


# --- query_type mapping ---------------------------------------------------

def test_query_type_mapping():
    cqt = inputs.connector_query_type
    assert cqt("hash_sha256") == "hash"
    assert cqt("hash_md5") == "hash"
    assert cqt("ipv4") == "ip"
    assert cqt("domain") == "domain"
    assert cqt("url") == "url"
    assert cqt("cve") == "tag"
    assert cqt("actor_name") == "tag"
    assert cqt("family_name") == "family"
    assert cqt("unknown") is None
