"""Synthesis tests — validity gate, budget-sized max_tokens, CVE prompt branch.
All offline (no real Opus)."""
from __future__ import annotations

import types

from src.research import synthesis


def _r(source, found=False, summary=None):
    return types.SimpleNamespace(
        source=source, found=found, summary=summary or {},
        source_down=False, not_applicable=False, from_cache=False,
    )


# --- validity gate --------------------------------------------------------

_GOOD = (
    "## Verdict\nThe indicator is a Cobalt Strike C2 per ThreatFox. "
    "MalwareBazaar has the sample; URLhaus shows a live distribution URL. "
    "Recommended action: block and hunt for beacon traffic across the estate. "
    "This brief is grounded entirely in the gathered abuse.ch evidence above."
)


def test_validate_good():
    ok, why = synthesis.validate(_GOOD)
    assert ok and why is None


def test_validate_too_short():
    ok, why = synthesis.validate("ThreatFox says hi.")
    assert not ok and "short" in why


def test_validate_deflection():
    text = "I cannot help with that request. " * 10 + "ThreatFox"
    ok, why = synthesis.validate(text)
    assert not ok and "deflection" in why


def test_validate_no_source_attribution():
    text = ("This is a long analytical paragraph about a malicious indicator "
            "with plenty of detail and well over two hundred characters of "
            "text, but it never names any of the gathered intelligence "
            "sources, which is exactly the hallucination tell we screen for.")
    ok, why = synthesis.validate(text)
    assert not ok and "source attribution" in why


# --- budget-sized max_tokens ---------------------------------------------

def test_max_tokens_enough_budget_hits_ceiling():
    # $0.25 with small input -> far more than the ceiling is affordable
    out = synthesis.max_output_tokens_for_budget(0.25, 2000, 800)
    assert out == synthesis.OUTPUT_TOKEN_CEILING


def test_max_tokens_zero_when_below_min():
    # tiny budget cannot fund 800 output tokens -> 0 (=> CAPPED)
    out = synthesis.max_output_tokens_for_budget(0.001, 2000, 800)
    assert out == 0


def test_max_tokens_zero_when_input_alone_exceeds_budget():
    out = synthesis.max_output_tokens_for_budget(0.001, 100000, 800)
    assert out == 0


def test_usage_cost():
    usage = types.SimpleNamespace(input_tokens=1000, output_tokens=500)
    # (1000*5 + 500*25)/1e6 = 0.0175
    assert abs(synthesis.usage_cost_usd(usage) - 0.0175) < 1e-9


# --- CVE prompt branch (concrete, not freeform) --------------------------

def test_cve_sparse_branch():
    results = [_r("threatfox", found=True, summary={"count": 2, "iocs": []})]
    p = synthesis.build_user_prompt("CVE-2026-0257", "cve", "CVE-2026-0257", results)
    assert "Coverage gap" in p
    assert "NVD" in p and "EPSS" in p
    assert "Do NOT fill the coverage gap with training-data" in p


def test_cve_rich_branch():
    results = [_r("threatfox", found=True, summary={"count": 25, "iocs": []})]
    p = synthesis.build_user_prompt("CVE-2026-0257", "cve", "CVE-2026-0257", results)
    assert "25 tagged results" in p and "NVD/EPSS enrichment" in p
    assert "Coverage gap" not in p   # rich branch, not the sparse template


def test_non_cve_branch():
    results = [_r("threatfox", found=True, summary={"count": 1})]
    p = synthesis.build_user_prompt("8.8.8.8", "ipv4", "8.8.8.8", results)
    assert "analyst-grade brief" in p


def test_evidence_block_marks_unavailable():
    down = types.SimpleNamespace(source="urlhaus", found=False, summary={},
                                 source_down=True, not_applicable=False, from_cache=False)
    p = synthesis.build_user_prompt("8.8.8.8", "ipv4", "8.8.8.8", [down])
    assert "UNAVAILABLE" in p
