"""Tests for config.py — Feed dataclass + YAML loader semantics.

Focus: Phase 2b's `gate_on_keyword` field — the safe-default behavior
(absent in YAML → defaults True) is load-bearing for Phase 2 feed
expansion. A future feed added without the field must NOT silently
become un-gated.
"""
from __future__ import annotations

from src import config
from src.config import Feed


# --- Feed dataclass default ---

def test_feed_gate_on_keyword_defaults_true():
    """Feed instantiated WITHOUT gate_on_keyword defaults to True
    (conservative: gate-and-drop on no match)."""
    feed = Feed(name="X", url="http://x", source_tier="high", format="rss")
    assert feed.gate_on_keyword is True


def test_feed_gate_on_keyword_explicit_false():
    feed = Feed(
        name="X", url="http://x", source_tier="high", format="rss",
        gate_on_keyword=False,
    )
    assert feed.gate_on_keyword is False


def test_feed_gate_on_keyword_explicit_true():
    feed = Feed(
        name="X", url="http://x", source_tier="high", format="rss",
        gate_on_keyword=True,
    )
    assert feed.gate_on_keyword is True


# --- load_feeds YAML integration ---

def test_load_feeds_defaults_gate_when_key_absent(tmp_path):
    """A feeds.yaml entry that OMITS gate_on_keyword loads with the
    safe default True. Guards against silent un-gating of a future
    feed where the operator forgets the field."""
    p = tmp_path / "feeds.yaml"
    p.write_text(
        "feeds:\n"
        "  - name: NoFlagFeed\n"
        "    url: http://noflag.example/feed\n"
        "    source_tier: high\n"
        "    format: rss\n"
    )
    feeds = config.load_feeds(p)
    assert len(feeds) == 1
    assert feeds[0].gate_on_keyword is True


def test_load_feeds_respects_explicit_false(tmp_path):
    p = tmp_path / "feeds.yaml"
    p.write_text(
        "feeds:\n"
        "  - name: Curated\n"
        "    url: http://c.example/feed\n"
        "    source_tier: high\n"
        "    format: rss\n"
        "    gate_on_keyword: false\n"
    )
    feeds = config.load_feeds(p)
    assert feeds[0].gate_on_keyword is False


def test_load_feeds_mixed_explicit_and_default(tmp_path):
    p = tmp_path / "feeds.yaml"
    p.write_text(
        "feeds:\n"
        "  - name: Curated\n"
        "    url: http://c.example/feed\n"
        "    source_tier: high\n"
        "    format: rss\n"
        "    gate_on_keyword: false\n"
        "  - name: Noisy\n"
        "    url: http://n.example/feed\n"
        "    source_tier: medium\n"
        "    format: rss\n"
    )
    feeds = config.load_feeds(p)
    assert feeds[0].name == "Curated"
    assert feeds[0].gate_on_keyword is False
    assert feeds[1].name == "Noisy"
    assert feeds[1].gate_on_keyword is True


# --- live config sanity: the shipped feeds.yaml ---

def test_shipped_feeds_yaml_all_three_ungated():
    """The 3 curated/low-volume feeds in the shipped feeds.yaml are
    deliberately ungated under Phase 2b. If this test ever fails, a
    feed was reconfigured — confirm intent against AUDIT.md Phase 2b."""
    feeds = config.load_feeds()
    by_name = {f.name: f for f in feeds}
    expected_ungated = {
        "CISA Cybersecurity Advisories",
        "CISA Known Exploited Vulnerabilities catalog",
        "The DFIR Report",
    }
    for name in expected_ungated:
        assert name in by_name, "expected feed missing: " + name
        assert by_name[name].gate_on_keyword is False, (
            "feed %r should be gate_on_keyword=false" % name
        )
