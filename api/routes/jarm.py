"""
Env vars:
  MAX_RESULTS_PER_STEP (optional, default 200)
"""

import logging
import os

from fastapi import APIRouter, HTTPException, Query, Request

from api.cache import read, write
from api.models import JARMRecord

router = APIRouter()
_MAX = int(os.environ.get("MAX_RESULTS_PER_STEP", "200"))
logger = logging.getLogger(__name__)


def _map(result: dict) -> JARMRecord:
    sub = result.get("items", [])
    ip = next(
        (i["value"] for i in sub if i.get("type") == "ip" and not i.get("context")), ""
    )
    port_str = next(
        (
            i["value"]
            for i in sub
            if i.get("type") == "port-tcp" and not i.get("context")
        ),
        "0",
    )
    fingerprint = next(
        (i["value"] for i in sub if i.get("type") == "jarm-fuzzyhash"), ""
    )
    entity = next((i["value"] for i in sub if i.get("type") == "entity"), None)
    asn = next((i["value"] for i in sub if i.get("type") == "asn"), None)
    geo_area = next((i["value"] for i in sub if i.get("type") == "geo-area"), None)
    geo_country = next(
        (i["value"] for i in sub if i.get("type") == "geo-country"), None
    )
    try:
        port = int(port_str)
    except (ValueError, TypeError):
        port = 0
    return JARMRecord(
        ip=ip,
        port=port,
        fingerprint=fingerprint,
        entity=entity,
        asn=asn,
        geo_area=geo_area,
        geo_country=geo_country,
        date=result.get("date"),
    )


@router.get("/scan/jarm", response_model=list[JARMRecord], tags=["Fingerprint"])
async def jarm_lookup(
    request: Request,
    target: str = Query(..., description="IP address to fingerprint"),
    session_id: str = Query(...),
    max_results: int = Query(default=0),
) -> list[JARMRecord]:
    max_res = max_results or _MAX

    cached = read(session_id, f"jarm:{target}")
    if cached is not None:
        return [JARMRecord(**r) for r in cached]

    client = request.app.state.client
    try:
        results = await client.jarm(target, max_res)
    except Exception as exc:
        logger.error("JARM failed for %s: %s", target, exc)
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    records = [_map(r) for r in results]
    write(session_id, f"jarm:{target}", [r.model_dump() for r in records])
    return records
