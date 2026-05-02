import httpx
import pytest

from api.driftnet import DriftnetClient, dql_and, dql_not, dql_or


def test_dql_and():
    assert dql_and('ip:"1.2.3.4"', 'port:"443"') == '(ip:"1.2.3.4" AND port:"443")'


def test_dql_or():
    assert dql_or('ip:"1.2.3.4"', 'ip:"5.6.7.8"') == '(ip:"1.2.3.4" OR ip:"5.6.7.8")'


def test_dql_not():
    assert dql_not('ip:"1.2.3.4"') == 'NOT (ip:"1.2.3.4")'


def test_dql_compose():
    q = dql_and('domain:"example.com"', dql_not('subdomain:"internal.example.com"'))
    assert q == '(domain:"example.com" AND NOT (subdomain:"internal.example.com"))'


@pytest.mark.asyncio
async def test_collect_respects_max_results(respx_mock):
    base = "https://api.driftnet.io/v1"
    respx_mock.get(f"{base}/ct/log").mock(
        return_value=httpx.Response(
            200,
            json={
                "page": 0,
                "pages": 1,
                "result_count": 100,
                "results": [
                    {"date": "2026-01-01", "id": f"id{i}", "items": []}
                    for i in range(100)
                ],
            },
        )
    )

    client = DriftnetClient("fake-token", base)
    items = await client.ct("example.com", max_results=50)
    await client.close()

    assert len(items) == 50


@pytest.mark.asyncio
async def test_collect_stops_at_last_page(respx_mock):
    base = "https://api.driftnet.io/v1"
    call_count = 0

    def _handler(request):
        nonlocal call_count
        call_count += 1
        return httpx.Response(
            200,
            json={
                "page": 0,
                "pages": 1,  # only 1 page total
                "result_count": 30,
                "results": [
                    {"date": "2026-01-01", "id": f"id{i}", "items": []}
                    for i in range(30)
                ],
            },
        )

    respx_mock.get(f"{base}/ct/log").mock(side_effect=_handler)

    client = DriftnetClient("fake-token", base)
    items = await client.ct("example.com", max_results=200)
    await client.close()

    assert len(items) == 30
    assert call_count == 1


@pytest.mark.asyncio
async def test_get_handles_204(respx_mock):
    base = "https://api.driftnet.io/v1"
    respx_mock.get(f"{base}/scan/jarm").mock(return_value=httpx.Response(204))

    client = DriftnetClient("fake-token", base)
    items = await client.jarm("1.2.3.4", max_results=10)
    await client.close()

    assert items == []
