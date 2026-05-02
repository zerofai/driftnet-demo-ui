"""
Env vars:
  MAX_RESULTS_PER_STEP (optional, default 200)
"""

import logging
import os

from fastapi import APIRouter, HTTPException, Query, Request

from api.cache import read, write
from api.models import FaviconRecord

router = APIRouter()
_MAX = int(os.environ.get("MAX_RESULTS_PER_STEP", "200"))
logger = logging.getLogger(__name__)


def _map(result: dict) -> FaviconRecord:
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
    url = next((i["value"] for i in sub if i.get("type") == "url"), None)
    sha1 = next((i["value"] for i in sub if i.get("type") == "sha1"), None)
    sha256 = next((i["value"] for i in sub if i.get("type") == "sha256"), None)
    md5 = next((i["value"] for i in sub if i.get("type") == "md5"), None)
    murmur3 = next((i["value"] for i in sub if i.get("type") == "murmur3"), None)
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
    return FaviconRecord(
        ip=ip,
        port=port,
        url=url,
        sha1=sha1,
        sha256=sha256,
        md5=md5,
        murmur3=murmur3,
        entity=entity,
        asn=asn,
        geo_area=geo_area,
        geo_country=geo_country,
        date=result.get("date"),
    )


@router.get("/scan/favicons", response_model=list[FaviconRecord], tags=["Fingerprint"])
async def favicon_lookup(
    request: Request,
    target: str = Query(..., description="IP address to look up favicons for"),
    session_id: str = Query(...),
    max_results: int = Query(default=0),
) -> list[FaviconRecord]:
    max_res = max_results or _MAX

    cached = read(session_id, f"favicon:{target}")
    if cached is not None:
        return [FaviconRecord(**r) for r in cached]

    client = request.app.state.client
    try:
        results = await client.favicons(target, max_res)
    except Exception as exc:
        logger.error("Favicon lookup failed for %s: %s", target, exc)
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    records = [_map(r) for r in results]
    write(session_id, f"favicon:{target}", [r.model_dump() for r in records])
    return records
