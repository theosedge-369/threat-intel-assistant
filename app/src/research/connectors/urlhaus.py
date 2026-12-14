"""URLhaus connector (abuse.ch) — URL / host / payload lookups.

Path-based POST form-data under https://urlhaus-api.abuse.ch/v1/:
  - hash  -> /payload/  (sha256_hash or md5_hash; sha1 NOT supported)
  - url   -> /url/      (url=)
  - ip/domain -> /host/ (host=)
Response shapes differ per path but all carry ``query_status``; the summary
picks whichever known keys are present.
"""
from __future__ import annotations

import json
from typing import Any, Dict, Tuple

from src.research.connectors.base import BaseConnector

# keys worth surfacing to synthesis if present (union across payload/host/url)
_SUMMARY_KEYS = (
    "host", "url", "url_status", "threat", "date_added", "firstseen",
    "lastseen", "file_type", "file_size", "signature", "sha256_hash",
    "md5_hash", "url_count", "tags", "blacklists",
)


class URLhausConnector(BaseConnector):
    source = "urlhaus"
    endpoint = "https://urlhaus-api.abuse.ch/v1"

    def supports(self, query_type: str, normalized_ioc: str) -> bool:
        if query_type == "hash":
            # URLhaus payload lookups accept md5 (32) or sha256 (64) only.
            return len(normalized_ioc) in (32, 64)
        return query_type in ("ip", "domain", "url")

    def _fetch(self, query_type: str, normalized_ioc: str) -> Tuple[int, str]:
        if query_type == "hash":
            field = "sha256_hash" if len(normalized_ioc) == 64 else "md5_hash"
            r = self._client.post(self.endpoint + "/payload/",
                                  data={field: normalized_ioc})
        elif query_type == "url":
            r = self._client.post(self.endpoint + "/url/",
                                  data={"url": normalized_ioc})
        else:  # ip or domain
            r = self._client.post(self.endpoint + "/host/",
                                  data={"host": normalized_ioc})
        return r.status_code, r.text

    def _parse(
        self, query_type: str, normalized_ioc: str, http_status: int, text: str
    ) -> Tuple[bool, Dict[str, Any]]:
        obj = json.loads(text)
        qs = obj.get("query_status")
        if qs in ("no_results", "no_result"):
            return False, {"status": qs}
        if qs != "ok":
            raise ValueError("urlhaus query_status=%s" % qs)
        summary: Dict[str, Any] = {"status": "ok"}
        for k in _SUMMARY_KEYS:
            if obj.get(k) is not None:
                summary[k] = obj[k]
        urls = obj.get("urls") or []
        if urls:
            summary["url_count"] = summary.get("url_count", len(urls))
            summary["sample_urls"] = [u.get("url") for u in urls[:5]]
        return True, summary
