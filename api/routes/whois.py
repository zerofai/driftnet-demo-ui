import logging

from fastapi import APIRouter, HTTPException, Query, Request

from api.cache import read, write
from api.models import WHOISRecord

router = APIRouter()
_MAX_REVERSE = 50
logger = logging.getLogger(__name__)


def _map(data: dict) -> WHOISRecord:
    dom = data.get("domain", {})
    registrant = data.get("registrant", {})
    admin = data.get("admin", {})
    return WHOISRecord(
        domain=dom.get("name", data.get("query", "")),
        registrar=dom.get("registrar_name"),
        created=dom.get("created_norm") or dom.get("created"),
        expires=dom.get("expires_norm") or dom.get("expires"),
        status=dom.get("status"),
        dnssec=dom.get("dnssec"),
        nameservers=dom.get("nameservers", []),
        registrant_org=registrant.get("organization"),
        registrant_email=registrant.get("email"),
        admin_org=admin.get("organization"),
    )


@router.get("/whois", response_model=list[WHOISRecord], tags=["WHOIS"])
async def whois_lookup(
    request: Request,
    domain: str = Query(..., description="Domain to look up WHOIS for"),
    session_id: str = Query(...),
) -> list[WHOISRecord]:
    cached = read(session_id, f"whois:{domain}")
    if cached is not None:
        return [WHOISRecord(**r) for r in cached]

    client = request.app.state.client
    try:
        data = await client.whois(domain)
    except Exception as exc:
        logger.error("WHOIS failed for %s: %s", domain, exc)
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    if not data or "domain" not in data:
        return []

    records = [_map(data)]
    write(session_id, f"whois:{domain}", [r.model_dump() for r in records])
    return records
