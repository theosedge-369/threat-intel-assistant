"""Feodo Tracker connector (abuse.ch) — botnet C2 IP membership check.

Feodo has no per-IOC query API; it publishes a JSON IP blocklist at
https://feodotracker.abuse.ch/downloads/ipblocklist.json. So this connector
downloads the LIST (cached once per TTL under a constant key, NOT per IP — see
_cache_ioc) and checks membership locally. Serves the "ip" query type only.
Download succeeding with no match is found=False, success=True (cacheable).
"""
from __future__ import annotations

import json
from typing import Any, Dict, Tuple

from src.research.connectors.base import BaseConnector

_LIST_CACHE_KEY = "__feodo_ipblocklist__"


class FeodoConnector(BaseConnector):
    source = "feodo"
    endpoint = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"

    def supports(self, query_type: str, normalized_ioc: str) -> bool:
        return query_type == "ip"

    def _cache_ioc(self, query_type: str, normalized_ioc: str) -> str:
        # One shared list per TTL regardless of which IP is queried.
        return _LIST_CACHE_KEY

    def _fetch(self, query_type: str, normalized_ioc: str) -> Tuple[int, str]:
        r = self._client.get(self.endpoint)
        return r.status_code, r.text

    def _parse(
        self, query_type: str, normalized_ioc: str, http_status: int, text: str
    ) -> Tuple[bool, Dict[str, Any]]:
        arr = json.loads(text)
        if not isinstance(arr, list):
            raise ValueError("feodo: expected a JSON array")
        matches = [e for e in arr if e.get("ip_address") == normalized_ioc]
        if not matches:
            return False, {"status": "ok", "on_blocklist": False, "list_size": len(arr)}
        out = []
        for m in matches[:5]:
            out.append({
                "port": m.get("port"),
                "status": m.get("status"),
                "malware": m.get("malware"),
                "first_seen": m.get("first_seen"),
                "last_online": m.get("last_online"),
                "as_name": m.get("as_name"),
                "country": m.get("country"),
            })
        return True, {
            "status": "ok", "on_blocklist": True,
            "list_size": len(arr), "matches": out,
        }
