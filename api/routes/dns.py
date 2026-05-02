"""
Env vars:
  MAX_RESULTS_PER_STEP (optional, default 200)
"""

import logging
import os

from fastapi import APIRouter, HTTPException, Query, Request

from api.cache import read, write
from api.models import DNSMXRecord, DNSReverseRecord, DNSTXTRecord

router = APIRouter()
_MAX = int(os.environ.get("MAX_RESULTS_PER_STEP", "200"))
logger = logging.getLogger(__name__)


def _map_txt(result: dict) -> DNSTXTRecord:
    sub = result.get("items", [])
    hostname = next((i["value"] for i in sub if i.get("type") == "host"), "")
    value = next((i["value"] for i in sub if i.get("type") == "txt-record"), "")
    return DNSTXTRecord(hostname=hostname, value=value, date=result.get("date"))


def _map_mx(result: dict) -> DNSMXRecord:
    sub = result.get("items", [])
    hostname = next((i["value"] for i in sub if i.get("type") == "host"), "")
    value = next((i["value"] for i in sub if i.get("type") == "mx-record"), "")
    return DNSMXRecord(hostname=hostname, value=value, date=result.get("date"))


def _map_reverse(result: dict) -> DNSReverseRecord:
    sub = result.get("items", [])
    ip = next((i["value"] for i in sub if i.get("type") == "ip"), "")
    hostname = next((i["value"] for i in sub if i.get("type") == "host"), "")
    return DNSReverseRecord(ip=ip, hostname=hostname, date=result.get("date"))


@router.get("/dns/txt", response_model=list[DNSTXTRecord], tags=["DNS"])
async def dns_txt_lookup(
    request: Request,
    domain: str = Query(..., description="Domain to look up TXT records for"),
    session_id: str = Query(...),
    max_results: int = Query(default=0),
) -> list[DNSTXTRecord]:
    max_res = max_results or _MAX

    cached = read(session_id, f"dns_txt:{domain}")
    if cached is not None:
        return [DNSTXTRecord(**r) for r in cached]

    client = request.app.state.client
    try:
        results = await client.dns_txt(domain, max_res)
    except Exception as exc:
        logger.error("DNS TXT failed for %s: %s", domain, exc)
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    records = [_map_txt(r) for r in results]
    write(session_id, f"dns_txt:{domain}", [r.model_dump() for r in records])
    return records


@router.get("/dns/mx", response_model=list[DNSMXRecord], tags=["DNS"])
async def dns_mx_lookup(
    request: Request,
    domain: str = Query(..., description="Domain to look up MX records for"),
    session_id: str = Query(...),
    max_results: int = Query(default=0),
) -> list[DNSMXRecord]:
    max_res = max_results or _MAX

    cached = read(session_id, f"dns_mx:{domain}")
    if cached is not None:
        return [DNSMXRecord(**r) for r in cached]

    client = request.app.state.client
    try:
        results = await client.dns_mx(domain, max_res)
    except Exception as exc:
        logger.error("DNS MX failed for %s: %s", domain, exc)
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    records = [_map_mx(r) for r in results]
    write(session_id, f"dns_mx:{domain}", [r.model_dump() for r in records])
    return records


@router.get("/dns/reverse", response_model=list[DNSReverseRecord], tags=["DNS"])
async def dns_reverse_lookup(
    request: Request,
    ip: str = Query(..., description="IP address for reverse DNS lookup"),
    session_id: str = Query(...),
    max_results: int = Query(default=0),
) -> list[DNSReverseRecord]:
    max_res = max_results or _MAX

    cached = read(session_id, f"dns_reverse:{ip}")
    if cached is not None:
        return [DNSReverseRecord(**r) for r in cached]

    client = request.app.state.client
    try:
        results = await client.dns_reverse(ip, max_res)
    except Exception as exc:
        logger.error("DNS reverse failed for %s: %s", ip, exc)
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    records = [_map_reverse(r) for r in results]
    write(session_id, f"dns_reverse:{ip}", [r.model_dump() for r in records])
    return records
