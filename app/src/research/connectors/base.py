"""Shared connector base for the Research Engine (Phase R).

Every connector is a passive abuse.ch lookup. The base owns the common
lifecycle so each connector only declares what it queries and how to parse:

  not-applicable short-circuit  ->  24h success-only cache check  ->  timed
  HTTP call (Auth-Key header)  ->  audit row (EVERY call)  ->  parse  ->
  cache (success only)  ->  ConnectorResult

Partial-failure marking: a failed call returns ``source_down=True`` instead of
raising, so the synthesizer marks that source unavailable rather than failing
the whole run. Failures are NEVER cached (only ``query_status`` ok/no_results
are). abuse.ch calls are free, so connectors write a $0 audit row and do not
touch the daily-spend ledger; the per-run API-call cap is enforced by the
engine (Checkpoint D).

Subclasses implement: ``source`` (class attr), ``supports``, ``_fetch``,
``_parse`` (raises on an unparseable / unexpected-status body => source_down).
``_cache_ioc`` may be overridden when the response is not IOC-specific (Feodo).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple

import httpx

from src import config
from src.research import audit, cache


@dataclass
class ConnectorResult:
    source: str
    query_type: str
    normalized_ioc: str
    success: bool                 # query completed (ok or no_results)
    found: bool                   # actual data present
    http_status: Optional[int]
    response_json: str            # raw text (for cache + audit)
    summary: Dict[str, Any] = field(default_factory=dict)
    from_cache: bool = False
    source_down: bool = False     # call failed -> mark unavailable, do not cache
    not_applicable: bool = False  # connector does not serve this query_type
    error: Optional[str] = None
    duration_ms: int = 0


class BaseConnector:
    source = "base"
    endpoint = ""  # for audit display; subclasses set their base URL

    def __init__(
        self,
        client: Optional[httpx.Client] = None,
        auth_key: Optional[str] = None,
    ) -> None:
        self._owns = client is None
        self._client = client or httpx.Client(
            timeout=config.HTTP_TIMEOUT_S,
            headers={
                "Auth-Key": auth_key if auth_key is not None else config.ABUSECH_AUTH_KEY,
                "User-Agent": config.HTTP_USER_AGENT,
            },
            follow_redirects=True,
        )

    def close(self) -> None:
        if self._owns:
            self._client.close()

    # --- subclass hooks ---
    def supports(self, query_type: str, normalized_ioc: str) -> bool:
        raise NotImplementedError

    def _fetch(self, query_type: str, normalized_ioc: str) -> Tuple[int, str]:
        raise NotImplementedError

    def _parse(
        self, query_type: str, normalized_ioc: str, http_status: int, text: str
    ) -> Tuple[bool, Dict[str, Any]]:
        raise NotImplementedError

    def _cache_ioc(self, query_type: str, normalized_ioc: str) -> str:
        """Cache-key IOC component. Override when the response is not
        IOC-specific (Feodo caches one shared list under a constant key)."""
        return normalized_ioc

    def _query_summary(self, query_type: str, normalized_ioc: str) -> str:
        return "{}:{}".format(query_type, normalized_ioc[:48])

    # --- lifecycle ---
    def lookup(
        self,
        conn,
        run_id: int,
        query_type: str,
        normalized_ioc: str,
        ttl_hours: Optional[int] = None,
        use_cache: bool = True,
        audit_enabled: bool = True,
    ) -> ConnectorResult:
        ttl_hours = config.RESEARCH_CACHE_TTL_HOURS if ttl_hours is None else ttl_hours

        if not self.supports(query_type, normalized_ioc):
            return ConnectorResult(
                self.source, query_type, normalized_ioc, success=False,
                found=False, http_status=None, response_json="",
                not_applicable=True,
            )

        cache_ioc = self._cache_ioc(query_type, normalized_ioc)

        if use_cache:
            row = cache.get(conn, self.source, query_type, cache_ioc, ttl_hours)
            if row is not None:
                try:
                    found, summary = self._parse(
                        query_type, normalized_ioc,
                        row["http_status"], row["response_json"],
                    )
                except Exception as exc:  # noqa: BLE001 - cached body unparseable
                    found, summary = False, {"parse_error": str(exc)[:200]}
                return ConnectorResult(
                    self.source, query_type, normalized_ioc, success=True,
                    found=found, http_status=row["http_status"],
                    response_json=row["response_json"], summary=summary,
                    from_cache=True,
                )

        qsum = self._query_summary(query_type, normalized_ioc)
        t0 = time.monotonic()
        try:
            http_status, text = self._fetch(query_type, normalized_ioc)
        except Exception as exc:  # noqa: BLE001 - network/timeout -> source_down
            dur = int((time.monotonic() - t0) * 1000)
            if audit_enabled:
                audit.log_call(conn, run_id, "connector", self.source,
                               self.endpoint, qsum, None, 0, 0.0, dur)
            return ConnectorResult(
                self.source, query_type, normalized_ioc, success=False,
                found=False, http_status=None, response_json="",
                source_down=True,
                error="{}: {}".format(type(exc).__name__, exc)[:300],
                duration_ms=dur,
            )
        dur = int((time.monotonic() - t0) * 1000)

        try:
            if http_status != 200:
                raise ValueError("http {}".format(http_status))
            found, summary = self._parse(query_type, normalized_ioc, http_status, text)
        except Exception as exc:  # noqa: BLE001 - bad status / unparseable -> source_down
            if audit_enabled:
                audit.log_call(conn, run_id, "connector", self.source,
                               self.endpoint, qsum, http_status, 0, 0.0, dur)
            return ConnectorResult(
                self.source, query_type, normalized_ioc, success=False,
                found=False, http_status=http_status, response_json=text,
                source_down=True, error="parse: {}".format(exc)[:300],
                duration_ms=dur,
            )

        if audit_enabled:
            audit.log_call(conn, run_id, "connector", self.source,
                           self.endpoint, qsum, http_status, 1, 0.0, dur)
        cache.put(conn, self.source, query_type, cache_ioc, text, http_status, 1)
        return ConnectorResult(
            self.source, query_type, normalized_ioc, success=True, found=found,
            http_status=http_status, response_json=text, summary=summary,
            duration_ms=dur,
        )
