"""
Env vars:
  MAX_RESULTS_PER_STEP (optional, default 200)
"""

import asyncio
import logging
import os

from fastapi import APIRouter, HTTPException, Query, Request

from api.cache import read, write
from api.models import FDNSRecord

router = APIRouter()
_MAX = int(os.environ.get("MAX_RESULTS_PER_STEP", "200"))
logger = logging.getLogger(__name__)


def _map(result: dict) -> FDNSRecord:
    sub = result.get("items", [])
    hostname = next(
        (
            i["value"]
            for i in sub
            if i.get("is_metadata") and i.get("type") == "host" and not i.get("context")
        ),
        "",
    )
    _invalid_ips = {"0.0.0.0", "::", "::0"}
    ips_a = [
        i["value"]
        for i in sub
        if i.get("context") == "dns-a" and i.get("type") == "ip"
        and i.get("value") not in _invalid_ips
    ]
    ips_aaaa = [
        i["value"]
        for i in sub
        if i.get("context") == "dns-aaaa" and i.get("type") == "ip"
        and i.get("value") not in _invalid_ips
    ]
    # deduplicate nameservers (multiple scan dates produce duplicates)
    ns = list(
        dict.fromkeys(
            i["value"]
            for i in sub
            if i.get("context") == "dns-ns" and i.get("type") == "host"
        )
    )
    record_types = (
        (["A"] if ips_a else [])
        + (["AAAA"] if ips_aaaa else [])
        + (["NS"] if ns else [])
    )
    return FDNSRecord(
        hostname=hostname,
        ips=ips_a + ips_aaaa,
        record_types=record_types,
        nameservers=ns,
    )


@router.get("/fdns", response_model=list[FDNSRecord], tags=["FDNS"])
async def fdns_lookup(
    request: Request,
    domain: str = Query(..., description="Domain to resolve forward DNS for"),
    session_id: str = Query(...),
    max_results: int = Query(default=0),
) -> list[FDNSRecord]:
    max_res = max_results or _MAX

    cached = read(session_id, f"fdns:{domain}")
    if cached is not None:
        return [FDNSRecord(**r) for r in cached]

    client = request.app.state.client
    try:
        results = await client.fdns(domain, max_res)
    except Exception as exc:
        logger.error("FDNS lookup failed for %s: %s", domain, exc)
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    records = [_map(r) for r in results]
    write(session_id, f"fdns:{domain}", [r.model_dump() for r in records])
    return records


@router.get("/fdns/bulk", response_model=list[FDNSRecord], tags=["FDNS"])
async def fdns_bulk(
    request: Request,
    domains: str = Query(..., description="Comma-separated domains to resolve"),
    session_id: str = Query(...),
    max_results: int = Query(default=0),
) -> list[FDNSRecord]:
    max_res = max_results or _MAX
    domain_list = [d.strip() for d in domains.split(",") if d.strip()][:50]

    client = request.app.state.client

    async def _resolve_one(domain: str) -> list[FDNSRecord]:
        cached = read(session_id, f"fdns:{domain}")
        if cached is not None:
            return [FDNSRecord(**r) for r in cached]
        try:
            results = await client.fdns(domain, max_res)
            records = [_map(r) for r in results]
            write(session_id, f"fdns:{domain}", [r.model_dump() for r in records])
            return records
        except Exception as exc:
            logger.warning("FDNS bulk: %s failed: %s", domain, exc)
            return []

    all_results = await asyncio.gather(*[_resolve_one(d) for d in domain_list])
    combined = [record for batch in all_results for record in batch]
    return combined
