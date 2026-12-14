"""Keyword-filter tests."""
from src.filters import keyword_filter, match_keywords

KW = ["ransomware", "Scattered Spider", "0day", "financial sector"]


def test_match_is_case_insensitive():
    assert "ransomware" in match_keywords("RANSOMWARE ATTACK", "", KW)
    assert "Scattered Spider" in match_keywords("scattered spider hits", "", KW)


def test_match_in_title():
    assert match_keywords("Scattered Spider hits a bank", "plain body", KW) == [
        "Scattered Spider"
    ]


def test_match_in_body():
    matched = match_keywords("Generic headline", "researchers found a 0day", KW)
    assert "0day" in matched


def test_no_match_returns_empty():
    kept, matched = keyword_filter(
        {"title": "puppy of the week", "body_excerpt": "nothing relevant here"}, KW
    )
    assert kept is False
    assert matched == []


def test_multiple_matches():
    kept, matched = keyword_filter(
        {"title": "ransomware delivered via 0day", "body_excerpt": ""}, KW
    )
    assert kept is True
    assert set(matched) == {"ransomware", "0day"}


def test_multiword_keyword_matches():
    kept, matched = keyword_filter(
        {"title": "Report on the financial sector", "body_excerpt": ""}, KW
    )
    assert kept is True
    assert "financial sector" in matched


# --- Phase 2b Fix 2: root-form morphology (vulnerab, exploit) ---

# The two root-form replacements (`vulnerab` for vulnerability/vulnerable/
# vulnerabilities; `exploit` for exploit/exploited/exploits/exploiting/
# exploitation/exploitable) fix substring-morphology gaps surfaced by
# the Phase 2a flood-check (plural-only ICS advisories were dropped).

ROOT_KW = ["vulnerab", "exploit"]


def test_root_vulnerab_matches_plural_form():
    """The Phase 2b trigger case: plural-only article body now matches.
    Prior `vulnerability` keyword missed this because the trailing 'y'
    breaks the substring."""
    matched = match_keywords(
        "Advisory: Siemens Ruggedcom Rox",
        "contain multiple third-party vulnerabilities",
        ROOT_KW,
    )
    assert "vulnerab" in matched


def test_root_vulnerab_matches_singular_form():
    matched = match_keywords(
        "CVE-2026-XXXXX: new vulnerability disclosed", "", ROOT_KW
    )
    assert "vulnerab" in matched


def test_root_vulnerab_matches_adjective_form():
    matched = match_keywords(
        "All affected versions remain vulnerable until patched", "", ROOT_KW
    )
    assert "vulnerab" in matched


def test_root_exploit_matches_exploitation_form():
    """The exploitation-only case: previously the keyword `exploited`
    missed `active exploitation` because position 7 diverges (`exploited`
    has `-ted` where `exploitation` has `-tation`)."""
    matched = match_keywords(
        "CISA Adds Known Exploited Vulnerability",
        "based on evidence of active exploitation in the wild",
        ROOT_KW,
    )
    assert "exploit" in matched


def test_root_exploit_matches_past_tense_form():
    """Regression: anything the previous `exploited` keyword matched
    must still match under `exploit`."""
    matched = match_keywords(
        "Adversary exploited the unauthenticated endpoint", "", ROOT_KW
    )
    assert "exploit" in matched


def test_root_exploit_matches_present_and_gerund():
    matched1 = match_keywords("Threat actor continues to exploit the flaw", "", ROOT_KW)
    matched2 = match_keywords("Multiple groups exploiting CVE-XXXX", "", ROOT_KW)
    assert "exploit" in matched1
    assert "exploit" in matched2
