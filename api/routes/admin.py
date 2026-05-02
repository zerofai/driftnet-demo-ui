import logging

import httpx
from fastapi import APIRouter, Query, Request

from api.cache import delete_session, read, write
from api.driftnet import DriftnetClient
from api.models import QuotaInfo, TokenInfo, TokenUpdate, ValidateResult

logger = logging.getLogger(__name__)

router = APIRouter()


def _mask_token(token: str) -> str:
    if len(token) > 8:
        return token[:6] + "..." + token[-4:]
    return token[:3] + "..." if len(token) > 3 else "..."


@router.get("/admin/quota", response_model=QuotaInfo, tags=["Admin"])
async def get_quota(
    request: Request,
    session_id: str = Query(...),
) -> QuotaInfo:
    cached = read(session_id, "quota")
    if cached is not None:
        return QuotaInfo(**cached)

    client = request.app.state.client
    try:
        data = await client.get_user()
    except Exception as exc:
        logger.debug("admin/user unavailable: %s", exc)
        unavailable = QuotaInfo(remaining=-1)
        write(session_id, "quota", unavailable.model_dump())  # don't retry this session
        return unavailable

    quota = data.get("quota", {})
    info = QuotaInfo(
        remaining=int(quota.get("remaining", quota.get("credits_remaining", 0))),
        total=quota.get("total", quota.get("credits_total")),
        used=quota.get("used", quota.get("credits_used")),
    )
    write(session_id, "quota", info.model_dump())
    return info


@router.get("/admin/token-info", response_model=TokenInfo, tags=["Admin"])
async def get_token_info(request: Request) -> TokenInfo:
    token = getattr(request.app.state, "token", "")
    if not token:
        return TokenInfo(is_set=False, prefix="")
    return TokenInfo(is_set=True, prefix=_mask_token(token))


@router.put("/admin/token", response_model=TokenInfo, tags=["Admin"])
async def update_token(request: Request, body: TokenUpdate) -> TokenInfo:
    new_token = body.token.strip()
    base_url = getattr(request.app.state, "base_url", "https://api.driftnet.io/v1")

    old_client: DriftnetClient | None = getattr(request.app.state, "client", None)
    if old_client is not None:
        await old_client.close()

    request.app.state.client = DriftnetClient(new_token, base_url)
    request.app.state.token = new_token

    if not new_token:
        return TokenInfo(is_set=False, prefix="")
    return TokenInfo(is_set=True, prefix=_mask_token(new_token))


@router.get("/admin/validate", response_model=ValidateResult, tags=["Admin"])
async def validate_token(request: Request) -> ValidateResult:
    token = getattr(request.app.state, "token", "")
    if not token:
        return ValidateResult(valid=False, message="No API token set")

    client: DriftnetClient = request.app.state.client
    try:
        data = await client.get_user()
        username = data.get("email") or data.get("username") or data.get("name")
        quota = data.get("quota", {})
        remaining = quota.get("remaining", quota.get("credits_remaining"))
        return ValidateResult(
            valid=True,
            message="Token is valid",
            username=username,
            quota_remaining=int(remaining) if remaining is not None else None,
        )
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 401:
            return ValidateResult(
                valid=False, message="Invalid token (401 Unauthorized)"
            )
        if exc.response.status_code == 403:
            # Valid token but no admin scope — still counts as valid for API access
            return ValidateResult(valid=True, message="Token valid (no admin scope)")
        return ValidateResult(valid=False, message=f"HTTP {exc.response.status_code}")
    except Exception as exc:
        return ValidateResult(valid=False, message=f"Validation failed: {exc}")


@router.delete("/session/{session_id}", tags=["Admin"])
async def end_session(session_id: str) -> dict:
    delete_session(session_id)
    return {"deleted": session_id}
