"""Opus synthesis for the Research Engine (Phase R).

ONE Opus call per /research run, after all (capped) gathering is done — no
agentic loop. The model only synthesizes from gathered OSINT; it never decides
the next lookup. Three guarantees the consultation demanded:

  - cost is bounded in code: max_tokens is sized to the remaining budget so a
    single call cannot exceed the cap (not just post-hoc accounting);
  - the prompt forbids uncited assertion and gives CONCRETE per-branch
    instructions (notably the CVE-sparse-coverage branch) rather than
    "do your best", which is where training-data drift creeps in;
  - a validity gate rejects empty / deflection / un-sourced output (an output
    with zero source-name references is a hallucination tell).

No prompt caching: the bulk input is the dynamic OSINT payload, not a static
system prompt, so caching would not help (unlike Haiku triage).
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

import anthropic

# Opus 4.7 list prices (USD per million tokens), as of 2026-05.
PRICE_INPUT_PER_M = 5.00
PRICE_OUTPUT_PER_M = 25.00

# CVE tag results at or below this count trigger the sparse-coverage branch.
CVE_SPARSE_MAX = 3
# Hard ceiling on report length regardless of budget headroom (~analyst brief).
OUTPUT_TOKEN_CEILING = 3500

_SOURCE_NAME_RE = re.compile(r"threatfox|malwarebazaar|urlhaus|feodo", re.IGNORECASE)
_DEFLECTION_PATTERNS = (
    "i cannot", "i can't", "i can not", "i'm unable", "i am unable",
    "as an ai", "i won't be able", "cannot assist", "i'm not able to",
    "unable to assist", "i apologize, but i",
)

SYSTEM_PROMPT = (
    "You are a senior threat-intelligence analyst writing an analyst-grade "
    "brief for a financial-sector SOC. Write in concise, declarative, "
    "executive-brief voice — active verbs, no marketing language, no hedging.\n\n"
    "GROUNDING RULES (non-negotiable):\n"
    "- Ground EVERY claim in the GATHERED EVIDENCE provided in the user "
    "message. Cite the source by name (ThreatFox, MalwareBazaar, URLhaus, "
    "Feodo) for each substantive claim.\n"
    "- Do NOT introduce indicators, attributions, or facts that are not in "
    "the evidence. If you add general background, prefix it exactly with "
    "'General context (not from gathered sources):' so it is unmistakable.\n"
    "- If a source returned no results or was unavailable, say so explicitly "
    "by name. Never imply coverage you do not have.\n"
    "- Output GitHub-flavored markdown."
)


def usage_cost_usd(usage) -> float:
    inp = getattr(usage, "input_tokens", 0) or 0
    out = getattr(usage, "output_tokens", 0) or 0
    return (inp * PRICE_INPUT_PER_M + out * PRICE_OUTPUT_PER_M) / 1_000_000.0


def estimate_input_tokens(text: str) -> int:
    """Rough token estimate (~4 chars/token) for pre-call budget sizing."""
    return max(1, len(text) // 4)


def max_output_tokens_for_budget(
    remaining_usd: float, est_input_tokens: int, min_tokens: int,
    ceiling: int = OUTPUT_TOKEN_CEILING,
) -> int:
    """Largest output token count affordable within `remaining_usd`, capped at
    `ceiling`. Returns 0 if even `min_tokens` of output is unaffordable (caller
    then marks the run CAPPED and skips synthesis)."""
    input_cost = est_input_tokens * PRICE_INPUT_PER_M / 1_000_000.0
    out_budget = remaining_usd - input_cost
    if out_budget <= 0:
        return 0
    max_out = int(out_budget / (PRICE_OUTPUT_PER_M / 1_000_000.0))
    max_out = min(max_out, ceiling)
    return max_out if max_out >= min_tokens else 0


def _evidence_block(results: List[Any]) -> str:
    """Render connector results into a compact, model-readable evidence list.
    `results` are ConnectorResult-like objects (duck-typed for testability)."""
    import json
    lines: List[str] = []
    for r in results:
        if getattr(r, "not_applicable", False):
            continue
        name = r.source
        if getattr(r, "source_down", False):
            lines.append("### {} — UNAVAILABLE (could not be queried this run)".format(name))
        elif getattr(r, "found", False):
            lines.append("### {} — FOUND".format(name))
            lines.append("```json")
            lines.append(json.dumps(r.summary, indent=2)[:2500])
            lines.append("```")
        else:
            lines.append("### {} — no results".format(name))
    return "\n".join(lines) if lines else "(no sources applicable to this input type)"


def _task_block(input_type: str, normalized_ioc: str, results: List[Any]) -> str:
    """Per-input-type task instructions. The CVE path branches CONCRETELY on
    coverage so the model is never left to improvise from training data."""
    if input_type == "cve":
        # count ThreatFox tag results (the only abuse.ch CVE signal)
        tf_count = 0
        for r in results:
            if r.source == "threatfox" and getattr(r, "found", False):
                tf_count = int(r.summary.get("count", 0))
                break
        if tf_count <= CVE_SPARSE_MAX:
            return (
                "Input was the CVE {cve}. The abuse.ch ThreatFox tag query "
                "returned {n} result(s) (shown above). abuse.ch tag coverage "
                "of CVEs is PARTIAL — you MUST name this coverage gap "
                "explicitly in the report. Produce exactly:\n"
                "(a) **What we have** — summarize the {n} abuse.ch result(s), "
                "citing ThreatFox; if zero, say so.\n"
                "(b) **Coverage gap** — state plainly that abuse.ch tag "
                "coverage of CVEs is partial and this brief is NOT an "
                "authoritative view of {cve}.\n"
                "(c) **Recommended next action** — consult NVD and EPSS for "
                "authoritative scoring/exploitation data (planned for R-2).\n"
                "Do NOT fill the coverage gap with training-data claims about "
                "{cve}.".format(cve=normalized_ioc, n=tf_count)
            )
        return (
            "Input was the CVE {cve}. abuse.ch ThreatFox returned {n} tagged "
            "results (above). Summarize the tagged IOCs/samples (cite "
            "ThreatFox), then note that abuse.ch tag coverage of CVEs is "
            "partial and recommend NVD/EPSS enrichment (R-2) for "
            "authoritative scoring.".format(cve=normalized_ioc, n=tf_count)
        )
    return (
        "Produce an analyst-grade brief on {it} {ioc}:\n"
        "(1) one-line verdict;\n"
        "(2) what each source shows, citing each by name;\n"
        "(3) malware/threat attribution if present in the evidence;\n"
        "(4) recommended action for a financial-sector SOC.\n"
        "If all sources returned no data, say so plainly and recommend next "
        "steps — do not speculate beyond the evidence.".format(
            it=input_type, ioc=normalized_ioc)
    )


def build_user_prompt(
    raw: str, input_type: str, normalized_ioc: str, results: List[Any]
) -> str:
    return (
        "TARGET: {it}  {ioc}\nRAW INPUT: {raw}\n\n"
        "GATHERED EVIDENCE (passive OSINT — abuse.ch):\n{ev}\n\n"
        "TASK:\n{task}".format(
            it=input_type, ioc=normalized_ioc, raw=raw,
            ev=_evidence_block(results),
            task=_task_block(input_type, normalized_ioc, results),
        )
    )


def validate(text: str) -> Tuple[bool, Optional[str]]:
    """Validity gate: non-empty, >=200 chars, no deflection pattern, and at
    least one source-name reference (zero source refs = hallucination tell)."""
    if not text or len(text.strip()) < 200:
        return False, "too short (<200 chars)"
    low = text.lower()
    for p in _DEFLECTION_PATTERNS:
        if p in low:
            return False, "deflection pattern: {!r}".format(p)
    if not _SOURCE_NAME_RE.search(text):
        return False, "no source attribution (no ThreatFox/MalwareBazaar/URLhaus/Feodo reference)"
    return True, None


def _response_text(resp) -> str:
    parts = []
    for block in getattr(resp, "content", []) or []:
        if getattr(block, "type", "") == "text":
            parts.append(getattr(block, "text", ""))
    return "".join(parts).strip()


def synthesize(
    client: "anthropic.Anthropic",
    model: str,
    user_prompt: str,
    max_tokens: int,
) -> Tuple[str, float]:
    """Make the single Opus call. Returns (text, cost_usd). Raises
    anthropic.APIError on API failure (engine catches -> partial report)."""
    resp = client.messages.create(
        model=model,
        max_tokens=max_tokens,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": user_prompt}],
    )
    cost = usage_cost_usd(getattr(resp, "usage", None))
    return _response_text(resp), cost
