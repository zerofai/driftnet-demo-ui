"""
Env vars:
  MAX_RESULTS_PER_STEP (optional, default 200)
"""

import logging
import os

from fastapi import APIRouter, HTTPException, Query, Request

from api.cache import read, write
from api.models import JA4TScanRecord

router = APIRouter()
_MAX = int(os.environ.get("MAX_RESULTS_PER_STEP", "200"))
logger = logging.getLogger(__name__)


def _map(result: dict) -> JA4TScanRecord:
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
        (i["value"] for i in sub if i.get("type") == "ja4tscan-hash"), ""
    )
    entity = next(
        (i["value"] for i in sub if i.get("type") == "entity" and not i.get("context")),
        None,
    )
    try:
        port = int(port_str)
    except (ValueError, TypeError):
        port = 0
    return JA4TScanRecord(
        ip=ip,
        port=port,
        fingerprint=fingerprint,
        entity=entity,
        date=result.get("date"),
    )


@router.get("/scan/ja4tscan", response_model=list[JA4TScanRecord], tags=["Fingerprint"])
async def ja4tscan_lookup(
    request: Request,
    target: str = Query(..., description="IP address to fingerprint"),
    session_id: str = Query(...),
    max_results: int = Query(default=0),
) -> list[JA4TScanRecord]:
    max_res = max_results or _MAX

    cached = read(session_id, f"ja4tscan:{target}")
    if cached is not None:
        return [JA4TScanRecord(**r) for r in cached]

    client = request.app.state.client
    try:
        results = await client.ja4tscan(target, max_res)
    except Exception as exc:
        logger.error("JA4TScan failed for %s: %s", target, exc)
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    records = [_map(r) for r in results]
    write(session_id, f"ja4tscan:{target}", [r.model_dump() for r in records])
    return records
