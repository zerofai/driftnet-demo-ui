"""
Env vars:
  MAX_RESULTS_PER_STEP (optional, default 200)
"""

import asyncio
import logging
import os

from fastapi import APIRouter, HTTPException, Query, Request

from api.cache import read, write
from api.models import PortRecord

router = APIRouter()
_MAX = int(os.environ.get("MAX_RESULTS_PER_STEP", "200"))
logger = logging.getLogger(__name__)


def _map(result: dict) -> PortRecord:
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
    service = next(
        (
            i["value"]
            for i in sub
            if i.get("context") == "http" and i.get("type") == "server-banner"
        ),
        None,
    )
    status = next(
        (
            i["value"]
            for i in sub
            if i.get("context") == "http" and i.get("type") == "status-line"
        ),
        None,
    )
    entity = next(
        (i["value"] for i in sub if i.get("type") == "entity" and not i.get("context")),
        None,
    )
    try:
        port = int(port_str)
    except (ValueError, TypeError):
        port = 0
    return PortRecord(
        ip=ip,
        port=port,
        service=service,
        status=status,
        entity=entity,
        date=result.get("date"),
    )


@router.get("/scan/ports", response_model=list[PortRecord], tags=["Scan"])
async def port_scan(
    request: Request,
    target: str = Query(..., description="IP address or CIDR block to scan"),
    session_id: str = Query(...),
    max_results: int = Query(default=0),
) -> list[PortRecord]:
    max_res = max_results or _MAX

    cached = read(session_id, f"ports:{target}")
    if cached is not None:
        return [PortRecord(**r) for r in cached]

    client = request.app.state.client
    try:
        results = await client.protocols(target, max_res)
    except Exception as exc:
        logger.error("Scan failed for %s: %s", target, exc)
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    records = [_map(r) for r in results]
    write(session_id, f"ports:{target}", [r.model_dump() for r in records])
    return records


@router.get("/scan/ports/bulk", response_model=list[PortRecord], tags=["Scan"])
async def port_scan_bulk(
    request: Request,
    ips: str = Query(..., description="Comma-separated IP addresses (max 50)"),
    session_id: str = Query(...),
    max_results: int = Query(default=0),
) -> list[PortRecord]:
    max_res = max_results or _MAX
    ip_list = [ip.strip() for ip in ips.split(",") if ip.strip()][:50]

    client = request.app.state.client

    async def _scan_one(ip: str) -> list[PortRecord]:
        cached = read(session_id, f"ports:{ip}")
        if cached is not None:
            return [PortRecord(**r) for r in cached]
        try:
            results = await client.protocols(ip, max_res)
            records = [_map(r) for r in results]
            write(session_id, f"ports:{ip}", [r.model_dump() for r in records])
            return records
        except Exception as exc:
            logger.warning("Port scan bulk: %s failed: %s", ip, exc)
            return []

    all_results = await asyncio.gather(*[_scan_one(ip) for ip in ip_list])
    return [record for batch in all_results for record in batch]
