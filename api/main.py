"""
Env vars:
  DRIFTNET_API_TOKEN  (optional) - can also be set via the UI after startup
  DRIFTNET_API_BASE   (optional, default https://api.driftnet.io/v1)
  SESSION_TTL_MINUTES (optional, default 60)
"""

import asyncio
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI

from api.cache import purge_expired
from api.driftnet import DriftnetClient
from api.routes import (
    admin,
    ct,
    dns,
    favicon,
    fdns,
    ja4tscan,
    jarm,
    refs,
    scan,
    threat,
    whois,
)

_token = os.environ.get("DRIFTNET_API_TOKEN", "")
_base_url = os.environ.get("DRIFTNET_API_BASE", "https://api.driftnet.io/v1")

logger = logging.getLogger(__name__)


async def _purge_loop() -> None:
    ttl = int(os.environ.get("SESSION_TTL_MINUTES", "60"))
    interval = max(ttl * 30, 60)  # purge at half-TTL cadence, min 60s
    while True:
        await asyncio.sleep(interval)
        count = purge_expired()
        if count:
            logger.info("purged %d expired session DBs", count)


async def _verify_token(client: DriftnetClient) -> None:
    import httpx

    try:
        await client.get_user()
        logger.info("Driftnet token verified via admin/user")
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 401:
            logger.error(
                "DRIFTNET_API_TOKEN is invalid (401 Unauthorized) — update via UI"
            )
        else:
            # 403 = valid token, no admin scope — acceptable
            logger.info(
                "Driftnet token valid (admin/user returned %d)",
                exc.response.status_code,
            )
    except Exception as exc:
        logger.warning("Driftnet token check failed (network?): %s", exc)


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.token = _token
    app.state.base_url = _base_url
    client = DriftnetClient(_token, _base_url)
    if _token:
        await _verify_token(client)
    else:
        logger.warning(
            "DRIFTNET_API_TOKEN not set — provide via UI before making requests"
        )
    app.state.client = client
    task = asyncio.create_task(_purge_loop())
    logger.info("Driftnet client ready, base=%s", _base_url)
    yield
    task.cancel()
    await app.state.client.close()


app = FastAPI(title="Driftnet Demo API", lifespan=lifespan)

app.include_router(ct.router)
app.include_router(fdns.router)
app.include_router(whois.router)
app.include_router(scan.router)
app.include_router(jarm.router)
app.include_router(favicon.router)
app.include_router(ja4tscan.router)
app.include_router(dns.router)
app.include_router(refs.router)
app.include_router(threat.router)
app.include_router(admin.router)


@app.get("/health")
async def health() -> dict:
    return {"status": "ok"}
