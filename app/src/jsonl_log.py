"""Daily JSONL triage log for Build 1.

One file per UTC day at {DATA_DIR}/logs/triage-YYYY-MM-DD.jsonl; each
line is one triaged article (original fields + triage result).
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

from src import config


def log_path_for_today(log_dir: Optional[Path] = None) -> Path:
    log_dir = log_dir or config.LOG_DIR
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return log_dir / "triage-{}.jsonl".format(day)


def append_triage_record(record: Dict, log_dir: Optional[Path] = None) -> Path:
    """Append one record as a JSON line to the current UTC day's log.
    Returns the path written."""
    path = log_path_for_today(log_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False, sort_keys=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
    return path
