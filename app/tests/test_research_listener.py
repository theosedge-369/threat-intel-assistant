"""Listener tests — allowed-user filter (first check), command parse, dedup,
dispatch, heartbeat, and clean shutdown. All offline: getUpdates is a fake
http client; the engine runs with a stubbed Opus client + pre-seeded cache."""
from __future__ import annotations

import logging
import pathlib
import types

import httpx

from src import config
from src.research import cache, db as rdb, telegram_listener

_FIX = pathlib.Path(__file__).parent / "fixtures" / "research"
ALLOWED_USER, ALLOWED_CHAT, ALLOWED_THREAD = 111, 222, 333


# --- fakes ----------------------------------------------------------------

class _FakeResp:
    def __init__(self, data):
        self._d = data

    def raise_for_status(self):
        pass

    def json(self):
        return self._d


class _FakeHttp:
    def __init__(self, batches, on_get=None):
        self.batches = [list(b) for b in batches]
        self.calls = 0
        self.on_get = on_get

    def get(self, url, params=None):
        self.calls += 1
        if self.on_get:
            self.on_get(self)
        result = self.batches.pop(0) if self.batches else []
        return _FakeResp({"ok": True, "result": result})


class _StubOpus:
    def __init__(self, text):
        self.text = text
        self.calls = 0
        self.messages = self

    def create(self, **kw):
        self.calls += 1
        block = types.SimpleNamespace(type="text", text=self.text)
        usage = types.SimpleNamespace(input_tokens=1000, output_tokens=400)
        return types.SimpleNamespace(content=[block], usage=usage)


_GOOD = ("## Verdict\nPer ThreatFox this indicator is benign-unknown; URLhaus "
         "and Feodo show no match. Grounded entirely in the gathered abuse.ch "
         "evidence above with no external claims introduced beyond it at all.")


def _db(tmp_path):
    conn = rdb.connect(tmp_path / "research.db")
    rdb.init_db(conn)
    return conn


def _seed_ip(conn, ip):
    cache.put(conn, "threatfox", "ip", ip,
              (_FIX / "threatfox_search_ioc.json").read_text(), 200, 1)
    cache.put(conn, "urlhaus", "ip", ip,
              (_FIX / "urlhaus_host_no_results.json").read_text(), 200, 1)
    cache.put(conn, "feodo", "ip", "__feodo_ipblocklist__",
              (_FIX / "feodo_ipblocklist.json").read_text(), 200, 1)


def _listener(conn, http=None, client=None, on_result=None, on_text=None):
    return telegram_listener.ResearchListener(
        conn=conn, anthropic_client=client, http_client=http or _FakeHttp([]),
        on_result=on_result, on_text=on_text,
        allowed_user=ALLOWED_USER, allowed_chat=ALLOWED_CHAT,
        allowed_thread=ALLOWED_THREAD, token="x")


def _upd(uid, user=ALLOWED_USER, chat=ALLOWED_CHAT, thread=ALLOWED_THREAD,
         text="/research 8.8.8.8"):
    return {"update_id": uid, "message": {
        "from": {"id": user}, "chat": {"id": chat},
        "message_thread_id": thread, "text": text}}


# --- trust boundary: first check, all three must match --------------------

def test_drops_non_allowed_user(tmp_path):
    conn = _db(tmp_path)
    replies = []
    lst = _listener(conn, on_text=lambda *a: replies.append(a))
    assert lst.handle_update(_upd(1, user=999)) == "dropped"
    assert replies == []   # never answered
    assert conn.execute("SELECT COUNT(*) FROM research_runs").fetchone()[0] == 0


def test_drops_non_allowed_chat(tmp_path):
    conn = _db(tmp_path)
    assert _listener(conn).handle_update(_upd(1, chat=999)) == "dropped"


def test_drops_non_allowed_thread(tmp_path):
    conn = _db(tmp_path)
    assert _listener(conn).handle_update(_upd(1, thread=999)) == "dropped"


# --- command parsing ------------------------------------------------------

def test_ignores_non_command(tmp_path):
    conn = _db(tmp_path)
    assert _listener(conn).handle_update(_upd(1, text="hello there")) == "ignored"


def test_usage_on_empty_arg(tmp_path):
    conn = _db(tmp_path)
    replies = []
    lst = _listener(conn, on_text=lambda c, t, m: replies.append(m))
    assert lst.handle_update(_upd(1, text="/research")) == "usage"
    assert replies and "Usage:" in replies[0]


# --- dispatch + dedup (engine runs with stub Opus + seeded cache) --------

def test_dispatch_end_to_end(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RESEARCH_REPORT_DIR", tmp_path / "reports")
    conn = _db(tmp_path)
    _seed_ip(conn, "8.8.8.8")
    stub = _StubOpus(_GOOD)
    got = []
    lst = _listener(conn, client=stub, on_result=lambda r, c, t: got.append(r))
    status = lst.handle_update(_upd(5001))
    assert status == "dispatched" and stub.calls == 1
    assert got and got[0].status in ("DONE", "PARTIAL")
    assert pathlib.Path(got[0].report_path).exists()
    row = conn.execute("SELECT update_id FROM research_runs WHERE update_id=5001").fetchone()
    assert row is not None


def test_dedup_replay(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RESEARCH_REPORT_DIR", tmp_path / "reports")
    conn = _db(tmp_path)
    _seed_ip(conn, "8.8.8.8")
    stub = _StubOpus(_GOOD)
    lst = _listener(conn, client=stub)
    assert lst.handle_update(_upd(7001)) == "dispatched"
    assert lst.handle_update(_upd(7001)) == "duplicate"   # same update_id
    assert stub.calls == 1                                 # engine not re-run


# --- loop: heartbeat, shutdown between polls, error survival ---------------

def test_heartbeat_and_shutdown_between_polls(tmp_path, caplog):
    conn = _db(tmp_path)
    lst = None

    def stop_after_first(h):
        lst.request_shutdown()   # set shutdown DURING the poll

    fake = _FakeHttp([[]], on_get=stop_after_first)
    lst = _listener(conn, http=fake)
    with caplog.at_level(logging.INFO):
        lst.run_loop()
    assert fake.calls == 1 and lst._cycle == 1
    msgs = [r.getMessage() for r in caplog.records]
    assert any("heartbeat: cycle=1" in m for m in msgs)
    assert any("loop exited (shutdown)" in m for m in msgs)


def test_loop_survives_iteration_error(tmp_path, caplog):
    conn = _db(tmp_path)
    lst = None

    def boom(h):
        lst.request_shutdown()
        raise httpx.ConnectError("boom")

    fake = _FakeHttp([[]], on_get=boom)
    lst = _listener(conn, http=fake)
    with caplog.at_level(logging.ERROR):
        lst.run_loop()   # must not raise
    assert any("iteration error" in r.getMessage() for r in caplog.records)


def test_shutdown_before_start_is_zero_cycles(tmp_path):
    conn = _db(tmp_path)
    lst = _listener(conn, http=_FakeHttp([]))
    lst.request_shutdown()
    lst.run_loop()
    assert lst._cycle == 0


def test_offset_advances_and_acks(tmp_path):
    conn = _db(tmp_path)
    # a batch with a non-allowed update still advances the offset (Telegram ack)
    fake = _FakeHttp([[_upd(900, user=999)]])
    lst = _listener(conn, http=fake)
    lst.poll_once()
    assert lst._get_offset() == 900


def test_listener_disabled_by_default():
    # confirms the main.py gate default: loop is not started unless explicitly on
    assert config.RESEARCH_LISTENER_ENABLED is False
