"""
Env vars:
  DRIFTNET_API_TOKEN  (required) - Driftnet API bearer token
  DRIFTNET_API_BASE   (optional, default https://api.driftnet.io/v1)
  REQUESTS_CA_BUNDLE  (optional) - path to CA bundle for corporate TLS proxy
"""

import asyncio
import os
import ssl
from typing import Any
from urllib.parse import quote

import httpx

# Re-export so callers that imported from here keep working
from api.dql import dql_and, dql_not, dql_or

__all__ = ["dql_and", "dql_or", "dql_not", "DriftnetClient"]

_TIMEOUT = 30.0
_PAGE_SIZE = 100  # Driftnet fixed page size


def _ssl_context() -> ssl.SSLContext | bool:
    ca_bundle = os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("CURL_CA_BUNDLE")
    if not ca_bundle:
        return True
    return ssl.create_default_context(cafile=ca_bundle)


class DriftnetClient:
    def __init__(self, api_token: str, base_url: str) -> None:
        self._base = base_url.rstrip("/")
        self._http = httpx.AsyncClient(
            headers={"Authorization": f"Bearer {api_token}"},
            timeout=_TIMEOUT,
            verify=_ssl_context(),
        )
        self._sem = asyncio.Semaphore(5)

    async def close(self) -> None:
        await self._http.aclose()

    async def _get(self, path: str, params: dict[str, Any]) -> dict:
        # Build query string manually — Driftnet field syntax requires unencoded colons
        qs = "&".join(f"{k}={quote(str(v), safe=':')}" for k, v in params.items())
        url = f"{self._base}/{path}?{qs}" if qs else f"{self._base}/{path}"
        async with self._sem:
            resp = await self._http.get(url)
            # 204 or 404 both mean "no data for this query" — treat as empty
            if resp.status_code in (204, 404) or not resp.content:
                return {}
            resp.raise_for_status()
            return resp.json()

    async def _collect(
        self, path: str, params: dict[str, Any], max_results: int
    ) -> list[dict]:
        # All paginated Driftnet responses use "results" key and "pages" for total page count
        items: list[dict] = []
        page = 0
        while len(items) < max_results:
            data = await self._get(path, {**params, "page": page})
            page_items = data.get("results", [])
            items.extend(page_items)
            total_pages = data.get("pages", 1)
            if page >= total_pages - 1 or not page_items:
                break
            page += 1
        return items[:max_results]

    async def get_user(self) -> dict:
        return await self._get("admin/user", {})

    async def ct(self, domain: str, max_results: int = 200) -> list[dict]:
        return await self._collect("ct/log", {"field": f"host:{domain}"}, max_results)

    async def fdns(self, domain: str, max_results: int = 200) -> list[dict]:
        return await self._collect(
            "domain/fdns", {"host": domain, "most_recent": "true"}, max_results
        )

    async def whois(self, domain: str) -> dict:
        return await self._get("domain/whois", {"domain": domain})

    async def protocols(self, ip: str, max_results: int = 200) -> list[dict]:
        return await self._collect(
            "scan/protocols", {"ip": ip, "most_recent": "true"}, max_results
        )

    async def jarm(self, ip: str, max_results: int = 200) -> list[dict]:
        return await self._collect(
            "scan/jarm", {"ip": ip, "most_recent": "true"}, max_results
        )

    async def favicons(self, ip: str, max_results: int = 200) -> list[dict]:
        return await self._collect(
            "scan/favicons", {"field": f"ip:{ip}", "most_recent": "true"}, max_results
        )

    async def ja4tscan(self, ip: str, max_results: int = 200) -> list[dict]:
        return await self._collect(
            "scan/ja4tscan", {"ip": ip, "most_recent": "true"}, max_results
        )

    async def dns_txt(self, domain: str, max_results: int = 200) -> list[dict]:
        return await self._collect(
            "domain/txt", {"host": domain, "most_recent": "true"}, max_results
        )

    async def dns_mx(self, domain: str, max_results: int = 200) -> list[dict]:
        return await self._collect(
            "domain/mx", {"host": domain, "most_recent": "true"}, max_results
        )

    async def dns_reverse(self, ip: str, max_results: int = 200) -> list[dict]:
        return await self._collect(
            "domain/rdns", {"field": f"ip:{ip}", "most_recent": "true"}, max_results
        )

    async def ref_cve(self, cve_id: str) -> dict:
        return await self._get("ref/cve", {"id": cve_id})

    async def suggest_domains(self, prefix: str, limit: int = 20) -> list[dict]:
        data = await self._get("suggest/domains", {"prefix": prefix, "limit": limit})
        return data if isinstance(data, list) else []

