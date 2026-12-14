"""Research Engine orchestration + CLI entry (Phase R).

Flow for one /research run:
  detect -> (refuse if unknown) -> create run -> fan out to supporting
  connectors (api-call cap) -> budget + daily-ledger checks -> ONE Opus
  synthesis (max_tokens sized to remaining budget) -> validity gate ->
  markdown report -> finalize run.

Cost is enforced in code, never in the prompt: the daily ledger is consulted
and reserved BEFORE the Opus call and reconciled to actual after; if the
budget cannot fund a minimum-viable synthesis the run is marked CAPPED and a
gathered-data-only report is still produced. A source that errors is marked
unavailable (partial report), never fatal to the run.

CLI:  python -m src.research.engine <input>
"""
from __future__ import annotations

import logging
import sys
from dataclasses import dataclass, field
from typing import Any, List, Optional

import anthropic
import httpx

from src import config
from src.research import audit, db as rdb, inputs, ledger, reporter, synthesis
from src.research.connectors.feodo import FeodoConnector
from src.research.connectors.malwarebazaar import MalwareBazaarConnector
from src.research.connectors.threatfox import ThreatFoxConnector
from src.research.connectors.urlhaus import URLhausConnector

log = logging.getLogger("threatintel.research.engine")

DAILY_BUDGET_MSG = (
    "Daily research budget exhausted (${cap:.2f}). Resets at 00:00 UTC."
)


@dataclass
class EngineResult:
    refused: bool = False
    reason: Optional[str] = None          # refuse / budget message
    run_id: Optional[int] = None
    status: Optional[str] = None          # DONE|PARTIAL|CAPPED|FAILED
    detected_type: Optional[str] = None
    normalized_ioc: Optional[str] = None
    report_path: Optional[str] = None
    cost_usd: float = 0.0
    headline: Optional[str] = None
    results: List[Any] = field(default_factory=list)


def _connectors(http: httpx.Client):
    return [
        ThreatFoxConnector(client=http),
        MalwareBazaarConnector(client=http),
        URLhausConnector(client=http),
        FeodoConnector(client=http),
    ]


def run(
    raw: str,
    requested_by: int,
    chat_id: int,
    thread_id: Optional[int] = None,
    update_id: Optional[int] = None,
    conn=None,
    client: Optional["anthropic.Anthropic"] = None,
) -> EngineResult:
    detected = inputs.detect(raw)
    if not detected.ok:
        # Refuse at detection — no run row, no spend, never an LLM "best guess".
        return EngineResult(refused=True, reason=detected.reason,
                            detected_type=detected.type)

    query_type = inputs.connector_query_type(detected.type)
    own_conn = conn is None
    if own_conn:
        conn = rdb.connect()
    rdb.init_db(conn)
    run_id = rdb.create_run(
        conn, requested_by, chat_id, raw, detected.type, detected.normalized,
        thread_id=thread_id, update_id=update_id, status="RUNNING",
    )

    http = httpx.Client(
        timeout=config.HTTP_TIMEOUT_S,
        headers={"Auth-Key": config.ABUSECH_AUTH_KEY, "User-Agent": config.HTTP_USER_AGENT},
        follow_redirects=True,
    )
    results: List[Any] = []
    live_calls = 0
    try:
        for c in _connectors(http):
            if not c.supports(query_type, detected.normalized):
                continue
            if live_calls >= config.MAX_RESEARCH_API_CALLS:
                log.warning("api-call cap (%d) reached; skipping remaining connectors",
                            config.MAX_RESEARCH_API_CALLS)
                break
            res = c.lookup(conn, run_id, query_type, detected.normalized)
            results.append(res)
            if not res.from_cache and not res.not_applicable:
                live_calls += 1
    finally:
        http.close()

    # --- budget + daily-ledger gate (BEFORE any Opus call) ---
    if client is None:
        client = anthropic.Anthropic(api_key=config.ANTHROPIC_API_KEY_RESEARCH)

    user_prompt = synthesis.build_user_prompt(
        raw, detected.type, detected.normalized, results)
    est_input = synthesis.estimate_input_tokens(
        synthesis.SYSTEM_PROMPT + user_prompt)
    run_budget = min(config.MAX_RESEARCH_RUN_USD,
                     ledger.remaining(conn, config.MAX_RESEARCH_DAILY_USD))
    max_out = synthesis.max_output_tokens_for_budget(
        run_budget, est_input, config.RESEARCH_OPUS_MIN_TOKENS)

    synthesis_body = ""
    synthesis_note: Optional[str] = None
    status = "DONE"
    cost = 0.0

    if max_out == 0:
        # Cannot fund a minimum-viable synthesis. Hard refuse if the DAILY
        # budget is the binding constraint; otherwise produce a partial report.
        status = "CAPPED"
        if ledger.would_exceed(conn, config.MAX_RESEARCH_DAILY_USD,
                               config.RESEARCH_OPUS_MIN_TOKENS * synthesis.PRICE_OUTPUT_PER_M / 1e6):
            synthesis_note = (
                "Daily research budget exhausted — synthesis skipped; "
                "gathered evidence only.")
            log.warning("daily budget exhausted; skipping synthesis for run %s", run_id)
        else:
            synthesis_note = "Run budget too low for synthesis; gathered evidence only."
    else:
        # worst-case reservation, reconciled to actual after the call
        reserved = (est_input * synthesis.PRICE_INPUT_PER_M
                    + max_out * synthesis.PRICE_OUTPUT_PER_M) / 1e6
        ledger.reserve(conn, reserved)
        import time
        t0 = time.monotonic()
        try:
            text, cost = synthesis.synthesize(
                client, config.RESEARCH_SYNTHESIS_MODEL, user_prompt, max_out)
            ledger.reconcile(conn, reserved, cost)
            audit.log_call(conn, run_id, "llm", "anthropic",
                           config.RESEARCH_SYNTHESIS_MODEL, "synthesis:{}".format(detected.type),
                           200, 1, cost, int((time.monotonic() - t0) * 1000))
            ok, why = synthesis.validate(text)
            if ok:
                synthesis_body = text
                status = "PARTIAL" if any(getattr(r, "source_down", False) for r in results) else "DONE"
            else:
                status = "PARTIAL"
                synthesis_note = "Synthesis failed validity gate ({}); gathered evidence only.".format(why)
                log.warning("synthesis validity gate failed for run %s: %s", run_id, why)
        except anthropic.APIError as exc:
            ledger.release(conn, reserved)
            audit.log_call(conn, run_id, "llm", "anthropic",
                           config.RESEARCH_SYNTHESIS_MODEL, "synthesis:{}".format(detected.type),
                           None, 0, 0.0, int((time.monotonic() - t0) * 1000))
            status = "PARTIAL"
            synthesis_note = "Synthesis API error ({}); gathered evidence only.".format(type(exc).__name__)
            log.error("synthesis API error for run %s: %s", run_id, exc)

    api_calls_made = live_calls + (1 if cost > 0 or synthesis_body else 0)
    md = reporter.build_markdown(
        detected.type, detected.normalized, raw, run_id, status, cost,
        results, synthesis_body, synthesis_note)
    path = reporter.write_report(
        config.RESEARCH_REPORT_DIR, detected.type, detected.normalized, md)

    rdb.finalize_run(conn, run_id, status, api_calls_made=api_calls_made,
                     cost_usd=cost, report_path=str(path))
    if own_conn:
        conn.close()

    found = [r.source for r in results if getattr(r, "found", False)]
    headline = "{}: {} {} — data from {} — ${:.4f}".format(
        status, detected.type, detected.normalized,
        ", ".join(found) or "no sources", cost)
    return EngineResult(
        run_id=run_id, status=status, detected_type=detected.type,
        normalized_ioc=detected.normalized, report_path=str(path),
        cost_usd=cost, headline=headline, results=results)


def main(argv: Optional[List[str]] = None) -> int:
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    argv = argv if argv is not None else sys.argv[1:]
    raw = " ".join(argv).strip()
    if not raw:
        print("usage: python -m src.research.engine <input>")
        return 2
    res = run(raw, requested_by=0, chat_id=0)
    if res.refused:
        print("REFUSED: {}".format(res.reason))
        return 0
    print(res.headline)
    print("report: {}".format(res.report_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
