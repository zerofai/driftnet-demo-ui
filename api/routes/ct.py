"""
Env vars:
  MAX_RESULTS_PER_STEP (optional, default 200)
"""

import logging
import os

from fastapi import APIRouter, HTTPException, Query, Request

from api.cache import read, write
from api.models import CTRecord

router = APIRouter()
_MAX = int(os.environ.get("MAX_RESULTS_PER_STEP", "200"))
logger = logging.getLogger(__name__)


def _val(sub_items: list[dict], context: str, type_: str) -> list[str]:
    return [
        i["value"]
        for i in sub_items
        if i.get("context") == context and i.get("type") == type_
    ]


def _expand(result: dict) -> list[CTRecord]:
    """One CT log result → one CTRecord per DNS name (SAN entry)."""
    sub = result.get("items", [])
    hostnames = _val(sub, "cert-dns-name", "host")
    issuer = next(iter(_val(sub, "cert", "issuer")), None)
    valid_from = next(iter(_val(sub, "valid-from", "time")), None)
    valid_to = next(iter(_val(sub, "valid-to", "time")), None)
    return [
        CTRecord(subdomain=h, issuer=issuer, valid_from=valid_from, valid_to=valid_to)
        for h in hostnames
    ]


@router.get("/ct", response_model=list[CTRecord], tags=["CT Logs"])
async def ct_lookup(
    request: Request,
    domain: str = Query(..., description="Apex domain to discover subdomains for"),
    session_id: str = Query(...),
    max_results: int = Query(default=0),
) -> list[CTRecord]:
    max_res = max_results or _MAX

    cached = read(session_id, "ct")
    if cached is not None:
        return [CTRecord(**r) for r in cached]

    client = request.app.state.client
    try:
        results = await client.ct(domain, max_res)
    except Exception as exc:
        logger.error("CT lookup failed for %s: %s", domain, exc)
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    records = [rec for r in results for rec in _expand(r)]
    write(session_id, "ct", [r.model_dump() for r in records])
    return records
