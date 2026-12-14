"""Research Engine (Phase R) — investigative OSINT subsystem.

Runs alongside the push pipeline in the same container but is otherwise
isolated: its own SQLite database (``data/research.db``), its own Anthropic
key (``ANTHROPIC_API_KEY_RESEARCH``), and its own config namespace
(``RESEARCH_*`` / ``ABUSECH_AUTH_KEY``). See CLAUDE.md ``## Research Engine``
for the governing rules. Built in stages R-1 (foundation), R-2 (pivoting +
KB), R-3 (scheduled watchlist).
"""
