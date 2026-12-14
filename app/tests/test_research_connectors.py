"""Connector tests — parser correctness vs committed REAL abuse.ch fixtures,
the supports() matrix, and the BaseConnector lifecycle (cache / audit /
source_down) exercised offline with a fake connector.

Fixtures in tests/fixtures/research/ are verbatim live responses captured at
Checkpoint C (abuse.ch, 2026-05-30).
"""
from __future__ import annotations

import json
import pathlib

import httpx

from src.research import audit, cache, db as rdb
from src.research.connectors.base import BaseConnector
from src.research.connectors.feodo import FeodoConnector
from src.research.connectors.malwarebazaar import MalwareBazaarConnector
from src.research.connectors.threatfox import ThreatFoxConnector
from src.research.connectors.urlhaus import URLhausConnector

_FIX = pathlib.Path(__file__).parent / "fixtures" / "research"


def _load(name):
    return (_FIX / name).read_text()


# --- parser tests vs real fixtures ---------------------------------------

def test_threatfox_search_ioc():
    c = ThreatFoxConnector(client=httpx.Client(), auth_key="")
    found, s = c._parse("ip", "156.234.211.156", 200, _load("threatfox_search_ioc.json"))
    c.close()
    assert found and s["count"] == 1
    assert s["iocs"][0]["malware"] == "Cobalt Strike"
    assert s["iocs"][0]["ioc"] == "156.234.211.156:7661"


def test_threatfox_taginfo():
    c = ThreatFoxConnector(client=httpx.Client(), auth_key="")
    found, s = c._parse("tag", "Cobalt Strike", 200, _load("threatfox_taginfo.json"))
    c.close()
    assert found and s["count"] >= 1 and s["iocs"]


def test_threatfox_singular_no_result():
    # REGRESSION: ThreatFox returns "no_result" (singular) for zero hits;
    # data is a STRING there, not a list. Must be a clean negative, not raise.
    c = ThreatFoxConnector(client=httpx.Client(), auth_key="")
    body = '{"query_status": "no_result", "data": "Your search did not yield any results"}'
    found, s = c._parse("hash", "x" * 64, 200, body)
    c.close()
    assert found is False and s["status"] == "no_result"


def test_threatfox_unexpected_status_raises():
    c = ThreatFoxConnector(client=httpx.Client(), auth_key="")
    try:
        # not ok / not no_results -> raise -> caller marks source_down
        import pytest
        with pytest.raises(ValueError):
            c._parse("ip", "x", 200, '{"query_status": "illegal_search_term"}')
    finally:
        c.close()


def test_malwarebazaar_get_info():
    c = MalwareBazaarConnector(client=httpx.Client(), auth_key="")
    found, s = c._parse("hash", "752d" + "0" * 60, 200, _load("malwarebazaar_get_info.json"))
    c.close()
    assert found and s["status"] == "ok"
    assert s["sha256"] == "752d63d3590cfb8e419662bf8984e4b2d690d30848437220b3bc631ee1808a89"
    assert s["file_type"] == "elf"


def test_malwarebazaar_negative():
    c = MalwareBazaarConnector(client=httpx.Client(), auth_key="")
    found, s = c._parse("hash", "deadbeef", 200, '{"query_status": "hash_not_found"}')
    c.close()
    assert found is False and s["status"] == "hash_not_found"


def test_urlhaus_payload():
    c = URLhausConnector(client=httpx.Client(), auth_key="")
    found, s = c._parse("hash", "752d" + "0" * 60, 200, _load("urlhaus_payload.json"))
    c.close()
    assert found and s["status"] == "ok"
    assert s.get("url_count") and s.get("sample_urls")


def test_urlhaus_no_results():
    c = URLhausConnector(client=httpx.Client(), auth_key="")
    found, s = c._parse("domain", "example.com", 200, _load("urlhaus_host_no_results.json"))
    c.close()
    assert found is False and s["status"] == "no_results"


def test_feodo_hit_and_miss():
    c = FeodoConnector(client=httpx.Client(), auth_key="")
    text = _load("feodo_ipblocklist.json")
    found_hit, s_hit = c._parse("ip", "162.243.103.246", 200, text)
    found_miss, s_miss = c._parse("ip", "8.8.8.8", 200, text)
    c.close()
    assert found_hit and s_hit["on_blocklist"] and s_hit["matches"][0]["malware"] == "Emotet"
    assert found_miss is False and s_miss["on_blocklist"] is False


# --- supports() matrix ----------------------------------------------------

def test_supports_matrix():
    tf = ThreatFoxConnector(client=httpx.Client(), auth_key="")
    mb = MalwareBazaarConnector(client=httpx.Client(), auth_key="")
    uh = URLhausConnector(client=httpx.Client(), auth_key="")
    fe = FeodoConnector(client=httpx.Client(), auth_key="")
    try:
        assert tf.supports("tag", "x") and tf.supports("hash", "a" * 64)
        assert mb.supports("hash", "a" * 32) and not mb.supports("ip", "1.2.3.4")
        assert uh.supports("hash", "a" * 64) and uh.supports("hash", "a" * 32)
        assert not uh.supports("hash", "a" * 40)  # sha1 unsupported by URLhaus
        assert uh.supports("url", "http://x") and uh.supports("ip", "1.2.3.4")
        assert fe.supports("ip", "1.2.3.4") and not fe.supports("domain", "x.com")
    finally:
        for c in (tf, mb, uh, fe):
            c.close()


def test_feodo_cache_key_is_list_level():
    fe = FeodoConnector(client=httpx.Client(), auth_key="")
    # different IPs share ONE cached list (not one row per IP)
    assert fe._cache_ioc("ip", "1.1.1.1") == fe._cache_ioc("ip", "2.2.2.2")
    fe.close()


# --- BaseConnector lifecycle (offline, fake connector) -------------------

class _Fake(BaseConnector):
    source = "fake"
    endpoint = "http://fake"

    def __init__(self, behavior):
        super().__init__(client=httpx.Client(), auth_key="")
        self.behavior = behavior   # ("ok", status, text) | ("raise",)
        self.calls = 0

    def supports(self, query_type, normalized_ioc):
        return query_type == "ip"

    def _fetch(self, query_type, normalized_ioc):
        self.calls += 1
        if self.behavior[0] == "raise":
            raise httpx.ConnectError("boom")
        return self.behavior[1], self.behavior[2]

    def _parse(self, query_type, normalized_ioc, http_status, text):
        obj = json.loads(text)
        return obj.get("query_status") == "ok", {"echo": obj.get("query_status")}


def _run(conn):
    return rdb.create_run(conn, 1, 1, "x", "ipv4", "1.2.3.4")


def _db(tmp_path):
    conn = rdb.connect(tmp_path / "research.db")
    rdb.init_db(conn)
    return conn


def test_lifecycle_success_caches_and_audits(tmp_path):
    conn = _db(tmp_path)
    run_id = _run(conn)
    f = _Fake(("ok", 200, '{"query_status":"ok"}'))
    res = f.lookup(conn, run_id, "ip", "1.2.3.4")
    assert res.success and res.found and not res.from_cache and f.calls == 1
    assert len(audit.calls_for_run(conn, run_id)) == 1
    assert cache.get(conn, "fake", "ip", "1.2.3.4", 24) is not None


def test_lifecycle_second_call_hits_cache(tmp_path):
    conn = _db(tmp_path)
    run_id = _run(conn)
    f = _Fake(("ok", 200, '{"query_status":"ok"}'))
    f.lookup(conn, run_id, "ip", "1.2.3.4")
    res2 = f.lookup(conn, run_id, "ip", "1.2.3.4")
    assert res2.from_cache and f.calls == 1   # no second network call


def test_lifecycle_not_applicable_skips(tmp_path):
    conn = _db(tmp_path)
    run_id = _run(conn)
    f = _Fake(("ok", 200, "{}"))
    res = f.lookup(conn, run_id, "domain", "x.com")
    assert res.not_applicable and f.calls == 0
    assert audit.calls_for_run(conn, run_id) == []


def test_lifecycle_failure_is_source_down_not_cached(tmp_path):
    conn = _db(tmp_path)
    run_id = _run(conn)
    f = _Fake(("raise",))
    res = f.lookup(conn, run_id, "ip", "9.9.9.9")
    assert res.source_down and not res.success and f.calls == 1
    assert cache.get(conn, "fake", "ip", "9.9.9.9", 24) is None
    assert audit.calls_for_run(conn, run_id)[-1]["success"] == 0


def test_lifecycle_non_200_is_source_down(tmp_path):
    conn = _db(tmp_path)
    run_id = _run(conn)
    f = _Fake(("ok", 500, "oops"))
    res = f.lookup(conn, run_id, "ip", "5.5.5.5")
    assert res.source_down and res.http_status == 500
    assert cache.get(conn, "fake", "ip", "5.5.5.5", 24) is None
