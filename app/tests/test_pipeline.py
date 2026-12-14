"""Pipeline-helper tests.

B1.5-1d: full-fetch trigger.
Phase 2b: per-feed keyword-gate policy + JSONL kept_by_keyword fidelity.
"""
from src.config import Feed
from src.pipeline import _build_record, _needs_full_body, _proceeds_to_triage


# --- B1.5-1d: _needs_full_body ---

def test_needs_full_body_high_tier_rss():
    feed = Feed(name="DFIR", url="x", source_tier="high", format="rss")
    assert _needs_full_body(feed) is True


def test_needs_full_body_skips_json_feed():
    # KEV is high-tier but json — no full-fetch (it is not an RSS stub)
    feed = Feed(name="KEV", url="x", source_tier="high", format="json")
    assert _needs_full_body(feed) is False


def test_needs_full_body_skips_non_high_tier():
    feed = Feed(name="Blog", url="x", source_tier="medium", format="rss")
    assert _needs_full_body(feed) is False


# --- Phase 2b: _proceeds_to_triage truth-table (4 rows) ---

def _f(*, gate: bool) -> Feed:
    return Feed(name="T", url="x", source_tier="high", format="rss",
                gate_on_keyword=gate)


def test_proceeds_gated_feed_match_proceeds():
    """Gated feed + keyword match → proceed (status quo behavior)."""
    assert _proceeds_to_triage(_f(gate=True), kept_by_keyword=True) is True


def test_proceeds_gated_feed_no_match_dropped():
    """Gated feed + no match → drop (status quo: bounds Haiku spend on noisy feeds)."""
    assert _proceeds_to_triage(_f(gate=True), kept_by_keyword=False) is False


def test_proceeds_ungated_feed_match_proceeds():
    """Ungated feed + match → proceed."""
    assert _proceeds_to_triage(_f(gate=False), kept_by_keyword=True) is True


def test_proceeds_ungated_feed_no_match_proceeds():
    """Ungated feed + no match → STILL PROCEEDS — the Phase 2b fix.

    The Lunar Spider DFIR writeup had zero keyword matches and was
    silently pre-triage-dropped. Under the new policy, the ungated
    DFIR feed sends it to triage and the CRITICAL calibration decides.
    """
    assert _proceeds_to_triage(_f(gate=False), kept_by_keyword=False) is True


# --- Phase 2b: _build_record JSONL kept_by_keyword fidelity ---

def test_build_record_kept_true_when_filter_matched():
    """An article that matched a keyword is recorded as kept_by_keyword=true
    (status quo)."""
    article = {
        "url": "u", "url_hash": "h", "title": "t", "source": "s",
        "fetched_at": "x", "dedup_signature": "d",
        "_matched_keywords": ["ransomware"],
        "_kept_by_keyword": True,
    }
    rec = _build_record(article, stored_json="", result=None)
    assert rec["kept_by_keyword"] is True
    assert rec["matched_keywords"] == ["ransomware"]


def test_build_record_kept_false_when_ungated_no_match():
    """An ungated feed's article that reached triage with zero matches
    is recorded as kept_by_keyword=false — preserves the Lunar Spider
    analytical signal."""
    article = {
        "url": "u", "url_hash": "h", "title": "t", "source": "s",
        "fetched_at": "x", "dedup_signature": "d",
        "_matched_keywords": [],
        "_kept_by_keyword": False,
    }
    rec = _build_record(article, stored_json="", result=None)
    assert rec["kept_by_keyword"] is False
    assert rec["matched_keywords"] == []


def test_build_record_default_kept_true_when_field_absent():
    """Backward-safety: an article dict that omits _kept_by_keyword
    (legacy code path) defaults to True so JSONL stays well-typed."""
    article = {
        "url": "u", "url_hash": "h", "title": "t", "source": "s",
        "fetched_at": "x", "dedup_signature": "d",
    }
    rec = _build_record(article, stored_json="", result=None)
    assert rec["kept_by_keyword"] is True
