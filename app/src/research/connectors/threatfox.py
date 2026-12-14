"""ThreatFox connector (abuse.ch) — IOC / tag / family lookups.

POST JSON to https://threatfox-api.abuse.ch/api/v1/. Serves the broadest set
of query types: search_ioc (hash/ip/domain/url), taginfo (tag — the CVE/actor
routing path), malwareinfo (family). Response shape is uniform:
``{"query_status": "ok"|"no_results", "data": [ ...ioc records... ]}``.
"""
from __future__ import annotations

import json
from typing import Any, Dict, Tuple

from src.research.connectors.base import BaseConnector


class ThreatFoxConnector(BaseConnector):
    source = "threatfox"
    endpoint = "https://threatfox-api.abuse.ch/api/v1/"

    def supports(self, query_type: str, normalized_ioc: str) -> bool:
        return query_type in ("hash", "ip", "domain", "url", "tag", "family")

    def _fetch(self, query_type: str, normalized_ioc: str) -> Tuple[int, str]:
        if query_type == "tag":
            payload = {"query": "taginfo", "tag": normalized_ioc, "limit": 20}
        elif query_type == "family":
            payload = {"query": "malwareinfo", "malware": normalized_ioc, "limit": 20}
        else:  # hash / ip / domain / url
            payload = {"query": "search_ioc", "search_term": normalized_ioc}
        r = self._client.post(self.endpoint, json=payload)
        return r.status_code, r.text

    def _parse(
        self, query_type: str, normalized_ioc: str, http_status: int, text: str
    ) -> Tuple[bool, Dict[str, Any]]:
        obj = json.loads(text)
        qs = obj.get("query_status")
        # ThreatFox returns "no_result" (singular); other abuse.ch services use
        # "no_results" (plural). Accept both as a clean negative.
        if qs in ("no_result", "no_results"):
            return False, {"status": qs}
        if qs != "ok":
            raise ValueError("threatfox query_status=%s" % qs)
        data = obj.get("data") or []
        iocs = []
        for d in data[:10]:
            iocs.append({
                "ioc": d.get("ioc"),
                "ioc_type": d.get("ioc_type"),
                "threat_type": d.get("threat_type"),
                "malware": d.get("malware_printable") or d.get("malware"),
                "confidence_level": d.get("confidence_level"),
                "first_seen": d.get("first_seen"),
                "tags": d.get("tags") or [],
            })
        return True, {"status": "ok", "count": len(data), "iocs": iocs}
