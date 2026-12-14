"""Keyword filter for Build 1.

Case-insensitive substring match of the configured keywords against
an article's (title + body_excerpt). An article matching at least one
keyword is kept and sent to Haiku triage; a non-matching article is
stored but not triaged.
"""
from __future__ import annotations

from typing import Dict, List, Tuple


def match_keywords(title: str, body_excerpt: str, keywords: List[str]) -> List[str]:
    """Return the keywords that appear (case-insensitive substring) in
    title + body_excerpt. An empty list means nothing matched."""
    haystack = "{} {}".format(title or "", body_excerpt or "").lower()
    return [kw for kw in keywords if kw.lower() in haystack]


def keyword_filter(article: Dict, keywords: List[str]) -> Tuple[bool, List[str]]:
    """Apply the keyword filter to one article dict.

    Returns (kept, matched_keywords): kept is True iff at least one
    keyword matched.
    """
    matched = match_keywords(
        article.get("title", ""),
        article.get("body_excerpt", ""),
        keywords,
    )
    return (len(matched) > 0, matched)
