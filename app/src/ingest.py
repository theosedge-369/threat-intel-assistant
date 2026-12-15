"""Feed ingestion for Build 1.

Fetches each configured feed over HTTP (httpx, custom User-Agent,
15s timeout, exponential-backoff retry) and parses it into a uniform
list of article dicts. Two parsers: RSS/Atom via feedparser, and the
CISA KEV JSON catalog via a dedicated JSON path (windowed to recently
added entries, since the full catalog is large).

Article dict shape:
    url, url_hash, title, body_excerpt, source, fetched_at, dedup_signature
"""
from __future__ import annotations

import html
import json
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

import feedparser
import httpx
import trafilatura

from src import config, util


class IngestError(Exception):
    """Raised when a feed cannot be fetched or parsed."""


def _strip_html(text: str) -> str:
    """Crude HTML-to-text: drop tags, unescape entities, collapse space."""
    if not text:
        return ""
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def _make_article(url: str, title: str, body: str, source: str) -> Dict:
    title = (title or "").strip()
    return {
        "url": url,
        "url_hash": util.sha256_hex(url),
        "title": title,
        "body_excerpt": (body or "").strip()[: config.BODY_EXCERPT_CHARS],
        "source": source,
        "fetched_at": util.now_iso(),
        "dedup_signature": util.normalized_signature(title),
    }


def fetch_url(url: str, client: Optional[httpx.Client] = None) -> bytes:
    """GET a URL with retry + exponential backoff. Raises IngestError
    if all attempts (1 initial + HTTP_MAX_RETRIES) fail."""
    owns_client = client is None
    if owns_client:
        client = httpx.Client(
            timeout=config.HTTP_TIMEOUT_S,
            headers={"User-Agent": config.HTTP_USER_AGENT},
            follow_redirects=True,
        )
    try:
        last_exc: Optional[Exception] = None
        for attempt in range(config.HTTP_MAX_RETRIES + 1):
            try:
                resp = client.get(url)
                resp.raise_for_status()
                return resp.content
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt < config.HTTP_MAX_RETRIES:
                    time.sleep(2 ** attempt)  # 1s, 2s, 4s
        raise IngestError(
            f"fetch failed for {url} after {config.HTTP_MAX_RETRIES} "
            f"retries: {last_exc}"
        )
    finally:
        if owns_client:
            client.close()


def fetch_article_body(url: str, client: Optional[httpx.Client] = None) -> Optional[str]:
    """B1.5-1: fetch a full article page and extract its main body text.

    Used for high-tier RSS feeds (e.g. The DFIR Report) that serve only a
    thin excerpt. Reuses fetch_url's discipline (15s timeout, custom UA,
    3-retry exponential backoff). Returns the extracted body text, or None
    if the fetch or extraction fails — the caller then falls back to the
    existing thin excerpt (degraded, not broken).
    """
    try:
        html = fetch_url(url, client=client)
    except IngestError:
        return None
    try:
        text = trafilatura.extract(html)
    except Exception:  # noqa: BLE001 - extraction must never crash the pipeline
        return None
    if text and text.strip():
        return text.strip()
    return None


def parse_rss(content: bytes, feed: config.Feed) -> List[Dict]:
    """Parse RSS/Atom bytes into article dicts."""
    parsed = feedparser.parse(content)
    if parsed.bozo and not parsed.entries:
        raise IngestError(
            f"unparseable RSS for {feed.name}: {getattr(parsed, 'bozo_exception', '')}"
        )
    articles: List[Dict] = []
    for entry in parsed.entries:
        url = entry.get("link", "")
        title = entry.get("title", "")
        if not url or not title:
            continue
        body = ""
        if entry.get("content"):
            body = entry["content"][0].get("value", "")
        if not body:
            body = entry.get("summary", "")
        articles.append(_make_article(url, title, _strip_html(body), feed.name))
    return articles


def parse_kev_json(content: bytes, feed: config.Feed) -> List[Dict]:
    """Parse the CISA KEV JSON catalog, keeping only entries whose
    dateAdded falls within KEV_WINDOW_DAYS of now."""
    try:
        data = json.loads(content)
    except (json.JSONDecodeError, ValueError) as exc:
        raise IngestError(f"unparseable KEV JSON for {feed.name}: {exc}")

    cutoff = (
        datetime.now(timezone.utc) - timedelta(days=config.KEV_WINDOW_DAYS)
    ).date()
    articles: List[Dict] = []
    for vuln in data.get("vulnerabilities", []):
        try:
            added = datetime.strptime(vuln.get("dateAdded", ""), "%Y-%m-%d").date()
        except ValueError:
            continue
        if added < cutoff:
            continue
        cve = vuln.get("cveID", "").strip()
        if not cve:
            continue
        url = f"https://nvd.nist.gov/vuln/detail/{cve}"
        vuln_name = vuln.get("vulnerabilityName", "").strip()
        title = f"{cve}: {vuln_name}".strip()
        # B1.5-1c: the bare KEV row is terse; state the KEV-listing
        # signal explicitly so triage sees "CISA-confirmed active
        # exploitation + binding federal deadline" instead of inferring.
        body = (
            "This vulnerability is listed on the CISA Known Exploited "
            "Vulnerabilities (KEV) catalog. KEV listing means CISA has "
            "confirmed active exploitation in the wild and set a binding "
            "federal remediation deadline. "
            f"Vendor/project: {vuln.get('vendorProject', '')}. "
            f"Product: {vuln.get('product', '')}. "
            f"{vuln_name}. {vuln.get('shortDescription', '')} "
            f"Required action: {vuln.get('requiredAction', '')} "
            f"KEV date added: {vuln.get('dateAdded', '')}. "
            f"Remediation due date: {vuln.get('dueDate', '')}. "
            f"Known ransomware campaign use: "
            f"{vuln.get('knownRansomwareCampaignUse', 'Unknown')}."
        )
        articles.append(_make_article(url, title, _strip_html(body), feed.name))
    return articles


def ingest_feed(feed: config.Feed, client: Optional[httpx.Client] = None) -> List[Dict]:
    """Fetch and parse one feed. Raises IngestError on failure."""
    content = fetch_url(feed.url, client=client)
    if feed.format == "rss":
        return parse_rss(content, feed)
    if feed.format == "json":
        return parse_kev_json(content, feed)
    raise IngestError(f"unknown feed format '{feed.format}' for {feed.name}")
