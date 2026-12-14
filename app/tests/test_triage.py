"""Triage tests: JSON extraction, schema validation, mocked Haiku client.

No test makes a real network call — the Anthropic client is mocked.
"""
import json

import pytest
from pydantic import ValidationError

from src import triage
from src.models import TriageResult

VALID = {
    "relevance_0_10": 8,
    "tier": "CRITICAL",
    "brief_25w": "A watchlist actor exploited a zero-day against a bank.",
    "why_it_matters": ["Confirms active exploitation.", "Names a financial victim."],
    "mitre_ttps": ["T1059.001"],
}


# --- JSON extraction ---

def test_extract_json_bare():
    assert triage._extract_json(json.dumps(VALID))["tier"] == "CRITICAL"


def test_extract_json_with_code_fence():
    fenced = "```json\n" + json.dumps(VALID) + "\n```"
    assert triage._extract_json(fenced)["relevance_0_10"] == 8


def test_extract_json_with_surrounding_prose():
    text = "Here is the triage: " + json.dumps(VALID) + " -- hope that helps"
    assert triage._extract_json(text)["tier"] == "CRITICAL"


def test_extract_json_missing_raises():
    with pytest.raises(ValueError):
        triage._extract_json("there is no json object here")


# --- schema validation ---

def test_schema_accepts_valid():
    result = TriageResult.model_validate(VALID)
    assert result.tier == "CRITICAL"
    assert result.relevance_0_10 == 8


def test_schema_rejects_bad_tier():
    with pytest.raises(ValidationError):
        TriageResult.model_validate(dict(VALID, tier="URGENT"))


def test_schema_rejects_out_of_range_relevance():
    with pytest.raises(ValidationError):
        TriageResult.model_validate(dict(VALID, relevance_0_10=99))


def test_schema_rejects_empty_brief():
    with pytest.raises(ValidationError):
        TriageResult.model_validate(dict(VALID, brief_25w="   "))


# --- mocked Haiku client ---

class _Usage:
    input_tokens = 100
    output_tokens = 50
    cache_creation_input_tokens = 0
    cache_read_input_tokens = 0


class _Block:
    type = "text"

    def __init__(self, text):
        self.text = text


class _Response:
    def __init__(self, text):
        self.content = [_Block(text)]
        self.usage = _Usage()


class _Messages:
    def __init__(self, replies):
        self._replies = replies
        self.calls = 0

    def create(self, **kwargs):
        reply = self._replies[min(self.calls, len(self._replies) - 1)]
        self.calls += 1
        return _Response(reply)


class MockClient:
    def __init__(self, replies):
        self.messages = _Messages(replies)


ARTICLE = {"title": "t", "source": "s", "body_excerpt": "b"}


def test_triage_valid_first_try():
    client = MockClient([json.dumps(VALID)])
    result, stored, cost = triage.triage_article(client, ARTICLE, "SYSTEM")
    assert result is not None
    assert result.tier == "CRITICAL"
    assert client.messages.calls == 1
    assert cost > 0


def test_triage_retries_once_then_succeeds():
    client = MockClient(["this is not json", json.dumps(VALID)])
    result, stored, cost = triage.triage_article(client, ARTICLE, "SYSTEM")
    assert result is not None
    assert client.messages.calls == 2  # one retry


def test_triage_invalid_twice_returns_error_marker():
    client = MockClient(["garbage", "still garbage"])
    result, stored, cost = triage.triage_article(client, ARTICLE, "SYSTEM")
    assert result is None
    assert stored.startswith("ERROR:")
    assert client.messages.calls == 2  # initial + exactly one retry, no more
