"""Markdown report writer for the Research Engine (Phase R).

Writes a self-contained report to
``data/research/YYYY-MM-DD-HHMMSS-<slug>.md`` — header metadata + the Opus
synthesis body + an evidence appendix (compact per-source summaries), so the
report stands alone even when synthesis is sparse or unavailable. Delivery to
Telegram is via sendDocument (Checkpoint F); there is no web server and no
link (CLAUDE.md ## Research Engine).
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Optional

_SLUG_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def _slug(detected_type: str, normalized_ioc: str) -> str:
    base = normalized_ioc or detected_type or "research"
    base = _SLUG_RE.sub("_", base).strip("_")
    return (base[:40] or detected_type or "research")


def _timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d-%H%M%S")


def _evidence_appendix(results: List[Any]) -> str:
    lines = ["## Evidence appendix (raw OSINT summaries)", ""]
    for r in results:
        if getattr(r, "not_applicable", False):
            continue
        if getattr(r, "source_down", False):
            state = "UNAVAILABLE"
        elif getattr(r, "found", False):
            state = "FOUND"
        else:
            state = "no results"
        cached = " (cached)" if getattr(r, "from_cache", False) else ""
        lines.append("### {} — {}{}".format(r.source, state, cached))
        if getattr(r, "found", False) and getattr(r, "summary", None):
            lines.append("```json")
            lines.append(json.dumps(r.summary, indent=2))
            lines.append("```")
        lines.append("")
    return "\n".join(lines)


def build_markdown(
    detected_type: str,
    normalized_ioc: str,
    raw_input: str,
    run_id: int,
    status: str,
    cost_usd: float,
    results: List[Any],
    synthesis_body: str,
    synthesis_note: Optional[str] = None,
) -> str:
    queried = [r.source for r in results if not getattr(r, "not_applicable", False)]
    found = [r.source for r in results if getattr(r, "found", False)]
    header = [
        "# Research report — {} `{}`".format(detected_type, normalized_ioc),
        "",
        "- **Generated:** {} (UTC)".format(datetime.now(timezone.utc).isoformat()),
        "- **Run ID:** {}".format(run_id),
        "- **Status:** {}".format(status),
        "- **Raw input:** `{}`".format(raw_input),
        "- **Sources queried:** {}".format(", ".join(queried) or "(none)"),
        "- **Sources with data:** {}".format(", ".join(found) or "(none)"),
        "- **Synthesis cost:** ${:.4f}".format(cost_usd),
        "",
        "---",
        "",
    ]
    body = ["## Analyst brief", ""]
    if synthesis_note:
        body.append("> _Note: {}_".format(synthesis_note))
        body.append("")
    body.append(synthesis_body.strip() or "_No synthesis produced._")
    body.append("")
    body.append("---")
    body.append("")
    return "\n".join(header + body + [_evidence_appendix(results)])


def write_report(
    report_dir: Path,
    detected_type: str,
    normalized_ioc: str,
    markdown: str,
) -> Path:
    report_dir.mkdir(parents=True, exist_ok=True)
    path = report_dir / "{}-{}.md".format(_timestamp(), _slug(detected_type, normalized_ioc))
    path.write_text(markdown, encoding="utf-8")
    return path
