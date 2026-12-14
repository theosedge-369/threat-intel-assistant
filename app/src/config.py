"""Build 1 configuration: environment settings + config-file loaders.

Paths default to the in-container locations (`/app/data`, `/app/config`)
and are overridable via environment variables for local testing.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

import yaml

# --- paths (override DATA_DIR / CONFIG_DIR for local runs) ---
DATA_DIR = Path(os.environ.get("DATA_DIR", "/app/data"))
CONFIG_DIR = Path(os.environ.get("CONFIG_DIR", "/app/config"))
DB_PATH = DATA_DIR / "threatintel.db"
LOG_DIR = DATA_DIR / "logs"

# --- runtime settings ---
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()
POLL_INTERVAL_MIN = int(os.environ.get("POLL_INTERVAL_MIN", "30"))

# KEV is a full catalog (~1300 entries); only ingest entries added within
# this many days so a poll yields newly-known exploited vulns, not history.
KEV_WINDOW_DAYS = int(os.environ.get("KEV_WINDOW_DAYS", "14"))

# Cost controls. MAX_TRIAGE_PER_CYCLE caps how many articles are sent to
# Haiku in one cycle; MAX_RUN_USD is a hard circuit-breaker on cumulative
# spend within a single process run (keeps one run well under the $2
# session ceiling). MAX_DAILY_USD is the soft kill-switch cap from .env.
MAX_TRIAGE_PER_CYCLE = int(os.environ.get("MAX_TRIAGE_PER_CYCLE", "50"))
MAX_RUN_USD = float(os.environ.get("MAX_RUN_USD", "1.50"))
MAX_DAILY_USD = float(os.environ.get("MAX_DAILY_USD", "0.50"))

# --- HTTP ---
HTTP_TIMEOUT_S = 15
HTTP_MAX_RETRIES = 3
HTTP_USER_AGENT = "threatintel-bot/build-1 (+local)"

# --- triage ---
TRIAGE_MODEL = "claude-haiku-4-5-20251001"
TRIAGE_MAX_TOKENS = 600
BODY_EXCERPT_CHARS = 2000

ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "")


# --- B2: Telegram push delivery (PUSH-ONLY — no inbound) ---
# The bot token is read from env and never logged. Real value lives
# only on the NAS .env; .env.example carries PLACEHOLDER.
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")


def _int_env(name: str, default: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    try:
        return int(raw) if raw else default
    except ValueError:
        return default


TELEGRAM_THREAD_CRITICAL = _int_env("TELEGRAM_THREAD_CRITICAL")
TELEGRAM_THREAD_DAILY = _int_env("TELEGRAM_THREAD_DAILY")
TELEGRAM_THREAD_WEEKLY = _int_env("TELEGRAM_THREAD_WEEKLY")
TELEGRAM_THREAD_DRILLS = _int_env("TELEGRAM_THREAD_DRILLS")  # wired, unused in B2

# DEFAULT FALSE. When false, the pipeline runs fully but every send is
# replaced by a "would send to thread X: <subject>" log line — no real
# Telegram API call is made. Operator deploys with this false, watches
# logs, and flips to true only once delivery looks right.
TELEGRAM_ENABLED = (
    os.environ.get("TELEGRAM_ENABLED", "false").strip().lower()
    in ("true", "1", "yes")
)

# Group-rate-limit cap (msg/min); Telegram allows ~20/min to a group.
TELEGRAM_RATE_LIMIT_PER_MIN = _int_env("TELEGRAM_RATE_LIMIT_PER_MIN", 20)

# Digest cadence (UTC).
TELEGRAM_DAILY_FLUSH_UTC = os.environ.get("TELEGRAM_DAILY_FLUSH_UTC", "12:00")
TELEGRAM_WEEKLY_FLUSH_DAY = os.environ.get("TELEGRAM_WEEKLY_FLUSH_DAY", "mon")
TELEGRAM_WEEKLY_FLUSH_UTC = os.environ.get("TELEGRAM_WEEKLY_FLUSH_UTC", "12:00")

TELEGRAM_API_BASE = "https://api.telegram.org"


# --- Phase R: Research Engine (separate subsystem; see CLAUDE.md ## Research Engine) ---
# Separate DB + separate Anthropic key from the push pipeline: a research bug
# must not be able to corrupt or starve the push bot (the core product).
RESEARCH_DB_PATH = DATA_DIR / "research.db"
RESEARCH_REPORT_DIR = DATA_DIR / "research"

# Dedicated key — NEVER reuse ANTHROPIC_API_KEY. Each has its own console cap.
ANTHROPIC_API_KEY_RESEARCH = os.environ.get("ANTHROPIC_API_KEY_RESEARCH", "")
# Single shared abuse.ch Auth-Key (consolidated APIs 2025-26; mandatory header).
ABUSECH_AUTH_KEY = os.environ.get("ABUSECH_AUTH_KEY", "")

# Trust boundary (code-level). Inbound /research is dropped unless it matches
# ALL THREE. 0 means "unset" -> the listener treats every update as unauthorized.
RESEARCH_ALLOWED_USER_ID = _int_env("RESEARCH_ALLOWED_USER_ID")
RESEARCH_ALLOWED_CHAT_ID = _int_env("RESEARCH_ALLOWED_CHAT_ID")
TELEGRAM_RESEARCH_THREAD_ID = _int_env("TELEGRAM_RESEARCH_THREAD_ID")

# DEFAULT FALSE — mirrors TELEGRAM_ENABLED. When false the live /research path
# is inactive; operator flips to true only after reviewing logs.
RESEARCH_LISTENER_ENABLED = (
    os.environ.get("RESEARCH_LISTENER_ENABLED", "false").strip().lower()
    in ("true", "1", "yes")
)

# Cost & rate caps — enforced in code, not prompt (see CLAUDE.md ## Research Engine).
MAX_RESEARCH_RUN_USD = float(os.environ.get("MAX_RESEARCH_RUN_USD", "0.25"))
MAX_RESEARCH_API_CALLS = int(os.environ.get("MAX_RESEARCH_API_CALLS", "30"))
MAX_RESEARCH_DAILY_USD = float(os.environ.get("MAX_RESEARCH_DAILY_USD", "2.00"))
RESEARCH_CACHE_TTL_HOURS = int(os.environ.get("RESEARCH_CACHE_TTL_HOURS", "24"))
TELEGRAM_LONGPOLL_TIMEOUT = int(os.environ.get("TELEGRAM_LONGPOLL_TIMEOUT", "25"))
# Below this many tokens of remaining budget, refuse synthesis (run -> CAPPED).
RESEARCH_OPUS_MIN_TOKENS = int(os.environ.get("RESEARCH_OPUS_MIN_TOKENS", "800"))
# Opus 4.7 for synthesis (spec choice; ~$5/$25 per MTok). The id is validated
# against the real API at Checkpoint D — a wrong id surfaces on the first call.
RESEARCH_SYNTHESIS_MODEL = os.environ.get(
    "RESEARCH_SYNTHESIS_MODEL", "claude-opus-4-7"
)
# Pivoting caps (Session 2; defined here so the full cap surface lives together).
MAX_RESEARCH_PIVOT_HOPS = int(os.environ.get("MAX_RESEARCH_PIVOT_HOPS", "2"))
MAX_RESEARCH_PIVOT_FANOUT = int(os.environ.get("MAX_RESEARCH_PIVOT_FANOUT", "5"))


@dataclass
class Feed:
    """One entry from feeds.yaml."""

    name: str
    url: str
    source_tier: str
    format: str  # "rss" or "json"
    # Phase 2b: per-feed control over the pre-triage keyword gate.
    # True (default, conservative)  — drop on no keyword match.
    # False — every new article reaches triage; triage.py is authoritative.
    # Curated / low-volume feeds (DFIR, CISA Advisories, KEV) set False so
    # zero-keyword-match primary research (the "Lunar Spider class") is not
    # silently dropped. Default-true keeps any newly-added feed gated until
    # the operator explicitly opts out.
    gate_on_keyword: bool = True


def load_feeds(path: Optional[Path] = None) -> List[Feed]:
    path = path or (CONFIG_DIR / "feeds.yaml")
    raw = yaml.safe_load(path.read_text())
    return [Feed(**entry) for entry in raw["feeds"]]


def load_keywords(path: Optional[Path] = None) -> List[str]:
    path = path or (CONFIG_DIR / "keywords.yaml")
    raw = yaml.safe_load(path.read_text())
    return [str(k) for k in raw["match_any"]]


def load_analyst_context(path: Optional[Path] = None) -> str:
    path = path or (CONFIG_DIR / "analyst_context.md")
    return path.read_text().strip()
