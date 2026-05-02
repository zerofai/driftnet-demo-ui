"""
Env vars: none specific to this module.
"""

import logging

from fastapi import APIRouter, HTTPException, Query, Request

from api.cache import read, write
from api.models import CVERecord, DomainSuggestion

router = APIRouter()
logger = logging.getLogger(__name__)


def _map_cve(data: dict) -> CVERecord:
    kev = data.get("kev") or {}
    cvss = data.get("cvss") or {}
    epss = data.get("epss") or {}
    return CVERecord(
        id=data.get("id", ""),
        cvss_score=cvss.get("score"),
        cvss_version=cvss.get("version"),
        epss_score=epss.get("score"),
        epss_percentile=epss.get("percentile"),
        kev_date_added=kev.get("date_added"),
        kev_product=kev.get("product"),
        kev_vendor=kev.get("vendor"),
        kev_ransomware=kev.get("ransomware_campaign"),
        summary=data.get("summary"),
    )


def _map_suggestion(item: dict) -> DomainSuggestion:
    return DomainSuggestion(
        domain_display=item.get("domain_display", item.get("domain", "")),
        domain_punycode=item.get("domain_punycode", item.get("domain", "")),
        subdomain_count=item.get("subdomain_count"),
        cidr_count=item.get("cidr_count"),
    )


@router.get("/ref/cve", response_model=CVERecord, tags=["Reference"])
async def cve_lookup(
    request: Request,
    id: str = Query(..., description="CVE identifier, e.g. CVE-2024-12345"),
    session_id: str = Query(...),
) -> CVERecord:
    cached = read(session_id, f"cve:{id}")
    if cached is not None:
        return CVERecord(**cached)

    client = request.app.state.client
    try:
        data = await client.ref_cve(id)
    except Exception as exc:
        logger.error("CVE lookup failed for %s: %s", id, exc)
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    if not data:
        raise HTTPException(status_code=404, detail=f"CVE {id} not found")

    record = _map_cve(data)
    write(session_id, f"cve:{id}", record.model_dump())
    return record


@router.get("/suggest/domains", response_model=list[DomainSuggestion], tags=["Suggest"])
async def suggest_domains(
    request: Request,
    prefix: str = Query(..., description="Domain prefix to autocomplete"),
    limit: int = Query(default=10, ge=1, le=50),
) -> list[DomainSuggestion]:
    # Quota-free fast endpoint — no caching needed
    client = request.app.state.client
    try:
        items = await client.suggest_domains(prefix, limit)
    except Exception as exc:
        logger.error("Suggest domains failed for %r: %s", prefix, exc)
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    return [_map_suggestion(item) for item in items]
