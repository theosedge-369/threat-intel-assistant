"""Engine orchestration tests — refuse path, end-to-end with a STUBBED Opus
client (no network), daily-cap CAPPED path, validity-fail PARTIAL path.

Connector network is avoided by pre-seeding the cache with real fixtures, so
every connector lookup is a cache hit (from_cache=True, no HTTP)."""
from __future__ import annotations

import pathlib
import types

from src import config
from src.research import audit, cache, db as rdb, engine, ledger

_FIX = pathlib.Path(__file__).parent / "fixtures" / "research"


def _seed_ip_caches(conn, ip):
    # threatfox ip -> search_ioc (found), urlhaus ip -> host (no_results),
    # feodo -> list under its constant key (ip not in list -> no match)
    cache.put(conn, "threatfox", "ip", ip,
              (_FIX / "threatfox_search_ioc.json").read_text(), 200, 1)
    cache.put(conn, "urlhaus", "ip", ip,
              (_FIX / "urlhaus_host_no_results.json").read_text(), 200, 1)
    cache.put(conn, "feodo", "ip", "__feodo_ipblocklist__",
              (_FIX / "feodo_ipblocklist.json").read_text(), 200, 1)


class _StubOpus:
    """Minimal anthropic-client stand-in: client.messages.create(...)."""

    def __init__(self, text, in_tok=1000, out_tok=500, raise_if_called=False):
        self.text = text
        self.in_tok = in_tok
        self.out_tok = out_tok
        self.raise_if_called = raise_if_called
        self.calls = 0
        self.messages = self

    def create(self, **kw):
        self.calls += 1
        if self.raise_if_called:
            raise AssertionError("Opus must not be called in this path")
        block = types.SimpleNamespace(type="text", text=self.text)
        usage = types.SimpleNamespace(input_tokens=self.in_tok, output_tokens=self.out_tok)
        return types.SimpleNamespace(content=[block], usage=usage)


_GOOD = (
    "## Verdict\nPer ThreatFox this IP is associated with Cobalt Strike C2 "
    "activity. URLhaus returned no results; Feodo shows no match. Recommended "
    "action for the SOC: block and hunt. Grounded entirely in the gathered "
    "abuse.ch evidence; no external claims introduced beyond what is shown."
)


def _db(tmp_path):
    conn = rdb.connect(tmp_path / "research.db")
    rdb.init_db(conn)
    return conn


def test_refuse_unknown_input(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RESEARCH_REPORT_DIR", tmp_path / "reports")
    conn = _db(tmp_path)
    res = engine.run("just some free text", 1, 1, conn=conn,
                     client=_StubOpus(_GOOD, raise_if_called=True))
    assert res.refused and res.reason and res.run_id is None
    # no run row, no spend
    assert conn.execute("SELECT COUNT(*) FROM research_runs").fetchone()[0] == 0


def test_end_to_end_stubbed(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RESEARCH_REPORT_DIR", tmp_path / "reports")
    conn = _db(tmp_path)
    _seed_ip_caches(conn, "8.8.8.8")
    stub = _StubOpus(_GOOD)
    res = engine.run("8.8.8.8", 1, 1, conn=conn, client=stub)
    assert stub.calls == 1
    assert res.status in ("DONE", "PARTIAL") and res.run_id
    # report written + contains the synthesis body
    p = pathlib.Path(res.report_path)
    assert p.exists()
    md = p.read_text()
    assert "Cobalt Strike" in md and "ThreatFox" in md
    # ledger charged the actual cost; run finalized; llm audit row present
    assert abs(ledger.spent_today(conn) - 0.0175) < 1e-9
    assert abs(res.cost_usd - 0.0175) < 1e-9
    row = rdb.get_run(conn, res.run_id)
    assert row["status"] == res.status and row["report_path"] == res.report_path
    llm = [r for r in audit.calls_for_run(conn, res.run_id) if r["call_type"] == "llm"]
    assert len(llm) == 1 and abs(llm[0]["cost_usd"] - 0.0175) < 1e-9


def test_daily_cap_skips_synthesis(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RESEARCH_REPORT_DIR", tmp_path / "reports")
    conn = _db(tmp_path)
    _seed_ip_caches(conn, "8.8.8.8")
    ledger.add(conn, config.MAX_RESEARCH_DAILY_USD)   # exhaust daily budget
    stub = _StubOpus(_GOOD, raise_if_called=True)     # must NOT be called
    res = engine.run("8.8.8.8", 1, 1, conn=conn, client=stub)
    assert stub.calls == 0 and res.status == "CAPPED" and res.cost_usd == 0.0
    # report still produced from gathered evidence
    assert pathlib.Path(res.report_path).exists()
    llm = [r for r in audit.calls_for_run(conn, res.run_id) if r["call_type"] == "llm"]
    assert llm == []


def test_validity_fail_is_partial(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RESEARCH_REPORT_DIR", tmp_path / "reports")
    conn = _db(tmp_path)
    _seed_ip_caches(conn, "8.8.8.8")
    # deflection output -> fails validity; we still paid -> reconciled
    stub = _StubOpus("I cannot help with that. " * 12 + "ThreatFox")
    res = engine.run("8.8.8.8", 1, 1, conn=conn, client=stub)
    assert stub.calls == 1 and res.status == "PARTIAL"
    md = pathlib.Path(res.report_path).read_text()
    assert "validity gate" in md            # the note is in the report
    assert "I cannot help" not in md        # the bad body is NOT included
    assert ledger.spent_today(conn) > 0     # cost reconciled even on reject
