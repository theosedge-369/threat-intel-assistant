"""Ingestion tests: RSS parsing, KEV JSON windowing, retry behaviour.

No test makes a real network call.
"""
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from src import config, ingest

FEED_RSS = config.Feed(name="Test RSS", url="http://x", source_tier="high", format="rss")
FEED_KEV = config.Feed(name="Test KEV", url="http://x", source_tier="high", format="json")


def test_parse_rss_basic():
    rss = (
        b'<?xml version="1.0"?><rss version="2.0"><channel><title>T</title>'
        b"<item><title>Ransomware hits a bank</title>"
        b"<link>https://example.com/1</link>"
        b"<description>A &lt;b&gt;ransomware&lt;/b&gt; incident report.</description>"
        b"</item></channel></rss>"
    )
    articles = ingest.parse_rss(rss, FEED_RSS)
    assert len(articles) == 1
    art = articles[0]
    assert art["title"] == "Ransomware hits a bank"
    assert art["url"] == "https://example.com/1"
    assert "ransomware" in art["body_excerpt"].lower()
    assert "<b>" not in art["body_excerpt"]  # HTML stripped
    assert art["source"] == "Test RSS"
    assert art["url_hash"] and art["dedup_signature"]


def test_parse_kev_json_windowing():
    recent = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%d")
    old = (datetime.now(timezone.utc) - timedelta(days=400)).strftime("%Y-%m-%d")
    payload = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-0001",
                "vulnerabilityName": "Recent bug",
                "dateAdded": recent,
                "shortDescription": "bad",
                "requiredAction": "patch",
                "knownRansomwareCampaignUse": "Known",
            },
            {
                "cveID": "CVE-2000-9999",
                "vulnerabilityName": "Ancient bug",
                "dateAdded": old,
                "shortDescription": "old",
                "requiredAction": "patch",
                "knownRansomwareCampaignUse": "Unknown",
            },
        ]
    }
    articles = ingest.parse_kev_json(json.dumps(payload).encode("utf-8"), FEED_KEV)
    assert len(articles) == 1  # only the in-window entry
    assert "CVE-2026-0001" in articles[0]["title"]
    assert articles[0]["url"].endswith("CVE-2026-0001")


def test_fetch_url_retries_then_raises(monkeypatch):
    calls = {"n": 0}

    class FakeClient:
        def get(self, url):
            calls["n"] += 1
            raise httpx.ConnectError("simulated connection failure")

        def close(self):
            pass

    monkeypatch.setattr(ingest.config, "HTTP_MAX_RETRIES", 2)
    monkeypatch.setattr(ingest.time, "sleep", lambda _seconds: None)

    with pytest.raises(ingest.IngestError):
        ingest.fetch_url("http://x", client=FakeClient())
    assert calls["n"] == 3  # 1 initial attempt + 2 retries
