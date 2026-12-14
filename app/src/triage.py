"""Haiku triage for Build 1.

Sends a keyword-matched article to claude-haiku-4-5 with a cached
system prompt (analyst persona + triage rules + JSON schema) and
parses the response into a validated TriageResult. Invalid responses
are retried once; a still-invalid response yields an 'ERROR:' marker.
"""
from __future__ import annotations

import json
import re
from typing import Dict, Optional, Tuple

import anthropic
from pydantic import ValidationError

from src import config
from src.models import TriageResult

# Haiku 4.5 list prices (USD per million tokens), as of 2026-05. Used
# only to compute the dry-run cost total from the real `usage` fields
# returned by the API.
PRICE_INPUT_PER_M = 1.00
PRICE_OUTPUT_PER_M = 5.00
PRICE_CACHE_WRITE_PER_M = 1.25   # 5-minute ephemeral cache write
PRICE_CACHE_READ_PER_M = 0.10

_RULES = """\
TRIAGE RULES:
- Write in concise, declarative, executive-brief voice. No marketing
  language, no hedging. Active verbs.
- "Relevance" (score 0-10) means: would this actually change what the
  analyst hunts for, detects, briefs on, or learns this week?
- Distinguish primary research (first-hand incident reports, original
  vendor threat research) from rehashes. Rehashes score lower.
- TIER ASSIGNMENT:
  CRITICAL is reserved for items that change what THIS analyst hunts,
  detects, or briefs on THIS WEEK. Raw CVSS severity ALONE never
  justifies CRITICAL. Assign CRITICAL only if at least one holds:
    * a watchlist actor (Scattered Spider; Lazarus and its subgroups,
      including APT38; APT41; RansomHub) is named in primary research;
    * a vulnerability is actively exploited -- in-the-wild, on the CISA
      KEV catalog, or under a CISA Emergency Directive -- AND affects
      infrastructure financial institutions actually run: enterprise
      network, security, identity, endpoint, or payment systems;
    * a financial-sector entity is named as a victim or target;
    * a CISA / FBI / Treasury joint advisory or a CISA Emergency
      Directive is issued.
  When the article states a vulnerability is on the CISA KEV catalog,
  criterion (b)'s "actively exploited" condition is SATISFIED by that
  fact alone -- do not require the prose to separately prove in-the-wild
  exploitation. A KEV-listed vulnerability in enterprise network,
  security, identity, endpoint, or payment infrastructure is CRITICAL.
  ICS / OT / SCADA / industrial-control / PLC vulnerabilities with NO
  financial-sector nexus are NOT CRITICAL regardless of CVSS. WEEKLY is
  their FLOOR -- assign WEEKLY (or DAILY only with a specific
  financial-sector reason). Do NOT SKIP them: they are real
  vulnerabilities, merely outside this analyst's beat.
  A local privilege-escalation vulnerability is NOT CRITICAL on
  KEV-listing alone -- it requires prior code execution on the host, so
  it is rarely what changes this week's hunt. Cap it at DAILY unless it
  is being chained in an actively-reported financial-sector campaign.
  A historical incident report -- an intrusion more than ~3 months old
  -- is high-value READING, not an urgent ping: cap it at DAILY or
  WEEKLY even when a watchlist actor or a still-exploitable CVE is
  involved. The ONLY exception is an article documenting a
  CURRENTLY-ACTIVE campaign (ongoing intrusions, fresh victims in the
  reporting period). The fact that a vulnerability "remains exploited"
  in general is NOT sufficient to make an old incident report CRITICAL
  -- the report itself must describe present-tense activity.
  DAILY = operationally relevant but not urgent. WEEKLY = useful
  background or context -- the floor for any real, current vulnerability.
  SKIP is only for items with no triage value: pure opinion or
  marketing, genuinely contentless text, or vulnerabilities in obsolete
  / long-end-of-life software with no current relevance. A real,
  current vulnerability is never SKIP.
- mitre_ttps: include MITRE ATT&CK technique IDs ONLY when explicitly
  stated in the article. Never infer them from described behavior. If
  none are stated, return an empty list.
- brief_25w: at most ~25 words.
- why_it_matters: 1-3 short points, each under ~20 words.
- If the article is opinion/commentary with no actionable detail,
  tier = SKIP regardless of how interesting it sounds.
"""

_SCHEMA = """\
OUTPUT: Respond with ONLY a single JSON object — no prose, no code
fences. Exactly these fields:
{
  "relevance_0_10": integer 0-10,
  "tier": "CRITICAL" | "DAILY" | "WEEKLY" | "SKIP",
  "brief_25w": string,
  "why_it_matters": array of 1-3 strings,
  "mitre_ttps": array of strings (may be empty)
}
"""


def build_system_prompt(analyst_context: str) -> str:
    """Assemble the static triage system prompt."""
    return "{}\n\n{}\n\n{}".format(analyst_context.strip(), _RULES, _SCHEMA)


def _user_prompt(article: Dict) -> str:
    return (
        "TITLE: {}\n\nSOURCE: {}\n\nBODY:\n{}".format(
            article.get("title", ""),
            article.get("source", ""),
            article.get("body_excerpt", ""),
        )
    )


def _response_text(resp) -> str:
    parts = []
    for block in getattr(resp, "content", []) or []:
        if getattr(block, "type", "") == "text":
            parts.append(getattr(block, "text", ""))
    return "".join(parts).strip()


def _extract_json(text: str) -> Dict:
    """Pull a JSON object out of a model response, tolerating stray
    code fences or surrounding prose."""
    t = text.strip()
    if t.startswith("```"):
        t = re.sub(r"^```[a-zA-Z]*\n?", "", t)
        t = re.sub(r"\n?```$", "", t).strip()
    start, end = t.find("{"), t.rfind("}")
    if start == -1 or end == -1 or end < start:
        raise ValueError("no JSON object found in response")
    return json.loads(t[start : end + 1])


def usage_cost_usd(usage) -> float:
    """Compute USD cost for one API call from its `usage` object."""
    inp = getattr(usage, "input_tokens", 0) or 0
    out = getattr(usage, "output_tokens", 0) or 0
    cache_write = getattr(usage, "cache_creation_input_tokens", 0) or 0
    cache_read = getattr(usage, "cache_read_input_tokens", 0) or 0
    return (
        inp * PRICE_INPUT_PER_M
        + out * PRICE_OUTPUT_PER_M
        + cache_write * PRICE_CACHE_WRITE_PER_M
        + cache_read * PRICE_CACHE_READ_PER_M
    ) / 1_000_000.0


def triage_article(
    client: "anthropic.Anthropic",
    article: Dict,
    system_prompt: str,
) -> Tuple[Optional[TriageResult], str, float]:
    """Triage one article via Haiku.

    Returns (result, stored_json, cost_usd):
      - result: a TriageResult, or None on unrecoverable failure
      - stored_json: the validated result as JSON, or an 'ERROR: ...'
        marker string suitable for the articles.triage_json column
      - cost_usd: summed cost of the API call(s) made
    """
    system_blocks = [
        {
            "type": "text",
            "text": system_prompt,
            "cache_control": {"type": "ephemeral"},
        }
    ]
    messages = [{"role": "user", "content": _user_prompt(article)}]
    total_cost = 0.0
    last_error = ""
    last_raw = ""

    for attempt in range(2):  # 1 initial attempt + 1 retry
        if attempt == 1:
            messages.append({"role": "assistant", "content": last_raw or "(empty)"})
            messages.append(
                {
                    "role": "user",
                    "content": (
                        "Your previous response did not match the schema. "
                        "Output ONLY the JSON object, nothing else."
                    ),
                }
            )
        try:
            resp = client.messages.create(
                model=config.TRIAGE_MODEL,
                max_tokens=config.TRIAGE_MAX_TOKENS,
                system=system_blocks,
                messages=messages,
            )
        except anthropic.APIError as exc:
            return None, "ERROR: API error: {}: {}".format(type(exc).__name__, exc), total_cost

        total_cost += usage_cost_usd(getattr(resp, "usage", None))
        last_raw = _response_text(resp)
        try:
            parsed = _extract_json(last_raw)
            result = TriageResult.model_validate(parsed)
            return result, result.model_dump_json(), total_cost
        except (json.JSONDecodeError, ValidationError, ValueError) as exc:
            last_error = str(exc).replace("\n", " ")[:300]
            continue

    return None, "ERROR: invalid triage response: {}".format(last_error), total_cost
