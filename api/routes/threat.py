import asyncio
import logging
import socket

from fastapi import APIRouter, Query, Request

from api.cache import read, write
from api.models import BadPortInfo, ThreatCorrelateRecord

router = APIRouter()
logger = logging.getLogger(__name__)

_MAX_IPS = 20

_BAD_PORTS = {22, 23, 3389, 5900, 5432, 3306, 27017, 6379, 9200, 8080, 8443}
_BAD_PORT_NAMES = {
    22: "SSH",
    23: "Telnet",
    3389: "RDP",
    5900: "VNC",
    5432: "PostgreSQL",
    3306: "MySQL",
    27017: "MongoDB",
    6379: "Redis",
    9200: "Elasticsearch",
    8080: "HTTP Alt",
    8443: "HTTPS Alt",
}

_KNOWN_JARMS: dict[str, dict] = {
    "07d14d16d21d21d07c42d41d00041d47e4e0ae17960b2a5b4fd6107fbb0926": {
        "label": "Cobalt Strike (default profile)",
        "category": "C2 Framework",
    },
    "07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1": {
        "label": "Metasploit Framework",
        "category": "C2 Framework",
    },
    "2ad2ad0002ad2ad00042d42d000000ad9bf51cc3f5a1e29eecb81d0c7b06eb": {
        "label": "Brute Ratel C4",
        "category": "C2 Framework",
    },
    "00000000000000aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
        "label": "Sliver C2",
        "category": "C2 Framework",
    },
    "29d29d15d29d29d00029d29d29d29de3a4b9e5c7f2d1892b3c5a7e8f4d6b2a": {
        "label": "Havoc C2",
        "category": "C2 Framework",
    },
    "2ad2ad0002ad2ad00041d2ad2ad41da5207249a18099be84ef5ac0a7b8f09b": {
        "label": "Interactsh OOB server",
        "category": "Testing / OOB",
    },
    "27d3ed3ed0003ed1dc42d43d00041d6183ff1bfae51ebd88d70384363d525c": {
        "label": "Cloudflare",
        "category": "Legitimate CDN",
    },
    "27d40d40d29d40d1dc42d43d00041d4689ee210389f4f6b4b5b1b93f92252d": {
        "label": "Amazon CloudFront",
        "category": "Legitimate CDN",
    },
}

_FAVICON_LOOKUP: dict[str, dict] = {
    "-1679806590": {"label": "Cobalt Strike (default favicon)", "category": "C2 / Implant"},
    "116323821": {"label": "Metasploit Pro", "category": "C2 / Implant"},
    "1448093194": {"label": "Fortinet FortiGate", "category": "Network Device"},
    "-553312614": {"label": "Cisco ASA (ASDM)", "category": "Network Device"},
    "1501462830": {"label": "Citrix Gateway", "category": "Remote Access"},
    "973528479": {"label": "Pulse Secure VPN", "category": "Remote Access"},
    "1148003507": {"label": "Grafana", "category": "Monitoring"},
    "-335242539": {"label": "Cloudflare error page", "category": "Cloud / CDN"},
}

_JA4T_LOOKUP: dict[str, dict] = {
    "t120300_c8_d8_i0_f0": {"label": "Linux 5.x / Cobalt Strike (Linux)", "category": "Linux"},
    "t120400_c8_d8_i0_f0": {"label": "Ubuntu 22.04", "category": "Linux"},
    "t65535_c64_d8_i1_f1": {"label": "Windows Server 2022", "category": "Windows"},
    "t64240_c64_d8_i1_f1": {"label": "Windows 10/11", "category": "Windows"},
    "t62460_c8_d8_i0_f0": {"label": "AWS EC2 (Amazon Linux 2)", "category": "Cloud"},
    "t4096_c4_d4_i0_f0": {"label": "Cisco IOS-XE", "category": "Network Device"},
    "t8192_c4_d4_i0_f0": {"label": "Fortinet FortiOS", "category": "Network Device"},
}

_C2_CATEGORIES = {"c2 framework", "c2 / implant"}


async def _resolve(hostname: str) -> str | None:
    try:
        loop = asyncio.get_event_loop()
        infos = await loop.getaddrinfo(hostname, None, family=socket.AF_INET)
        return infos[0][4][0] if infos else None
    except Exception:
        return None


def _extract_jarm(items: list[dict]) -> str | None:
    return next((i["value"] for i in items if i.get("type") == "jarm-fuzzyhash"), None)


def _extract_port(items: list[dict]) -> int:
    val = next(
        (i["value"] for i in items if i.get("type") == "port-tcp" and not i.get("context")),
        "0",
    )
    try:
        return int(val)
    except (ValueError, TypeError):
        return 0


async def _enrich_ip(client, ip: str, session_id: str) -> ThreatCorrelateRecord:
    cache_key = f"threat:{ip}"
    cached = read(session_id, cache_key)
    if cached is not None:
        return ThreatCorrelateRecord(**cached)

    jarm_task = asyncio.create_task(client.jarm(ip, max_results=10))
    favicon_task = asyncio.create_task(client.favicons(ip, max_results=10))
    ja4t_task = asyncio.create_task(client.ja4tscan(ip, max_results=10))
    ports_task = asyncio.create_task(client.protocols(ip, max_results=200))

    jarm_results, favicon_results, ja4t_results, port_results = await asyncio.gather(
        jarm_task, favicon_task, ja4t_task, ports_task, return_exceptions=True
    )

    # JARM
    jarm_fp = None
    if isinstance(jarm_results, list):
        for result in jarm_results:
            fp = _extract_jarm(result.get("items", []))
            if fp:
                jarm_fp = fp
                break

    # Favicon
    favicon_murmur3 = None
    if isinstance(favicon_results, list):
        for result in favicon_results:
            m = next(
                (i["value"] for i in result.get("items", []) if i.get("type") == "murmur3"),
                None,
            )
            if m:
                favicon_murmur3 = str(m)
                break

    # JA4TScan
    ja4t_fp = None
    if isinstance(ja4t_results, list):
        for result in ja4t_results:
            fp = next(
                (i["value"] for i in result.get("items", []) if i.get("type") == "ja4tscan-hash"),
                None,
            )
            if fp:
                ja4t_fp = fp
                break

    jarm_match = _KNOWN_JARMS.get(jarm_fp) if jarm_fp else None
    favicon_match = _FAVICON_LOOKUP.get(favicon_murmur3) if favicon_murmur3 else None
    ja4t_match = _JA4T_LOOKUP.get(ja4t_fp) if ja4t_fp else None

    is_c2 = bool(
        (jarm_match and jarm_match["category"].lower() in _C2_CATEGORIES)
        or (favicon_match and favicon_match["category"].lower() in _C2_CATEGORIES)
    )

    bad_ports: list[BadPortInfo] = []
    if isinstance(port_results, list):
        seen: set[int] = set()
        for result in port_results:
            port = _extract_port(result.get("items", []))
            if port in _BAD_PORTS and port not in seen:
                seen.add(port)
                bad_ports.append(BadPortInfo(port=port, service=_BAD_PORT_NAMES.get(port)))

    record = ThreatCorrelateRecord(
        ip=ip,
        jarm=jarm_fp,
        jarm_label=jarm_match["label"] if jarm_match else None,
        jarm_category=jarm_match["category"] if jarm_match else None,
        favicon_murmur3=favicon_murmur3,
        favicon_label=favicon_match["label"] if favicon_match else None,
        favicon_category=favicon_match["category"] if favicon_match else None,
        ja4tscan=ja4t_fp,
        ja4tscan_label=ja4t_match["label"] if ja4t_match else None,
        ja4tscan_category=ja4t_match["category"] if ja4t_match else None,
        bad_ports=bad_ports,
        is_c2=is_c2,
        has_bad_ports=bool(bad_ports),
    )
    write(session_id, cache_key, record.model_dump())
    return record


@router.get("/threat/correlate", response_model=list[ThreatCorrelateRecord], tags=["Threat"])
async def threat_correlate(
    request: Request,
    session_id: str = Query(...),
    ips: str = Query(default="", description="Comma-separated IP addresses"),
    hostnames: str = Query(default="", description="Comma-separated hostnames to resolve"),
) -> list[ThreatCorrelateRecord]:
    pairs: list[tuple[str, str | None]] = []

    for ip in (i.strip() for i in ips.split(",") if i.strip()):
        pairs.append((ip, None))

    if hostnames:
        resolve_tasks = [
            _resolve(h.strip()) for h in hostnames.split(",") if h.strip()
        ]
        hostname_list = [h.strip() for h in hostnames.split(",") if h.strip()]
        resolved = await asyncio.gather(*resolve_tasks)
        for h, ip in zip(hostname_list, resolved):
            if ip:
                pairs.append((ip, h))
            else:
                logger.warning("Could not resolve hostname: %s", h)

    seen_ips: dict[str, str | None] = {}
    for ip, hostname in pairs:
        if ip not in seen_ips:
            seen_ips[ip] = hostname

    final_ips = list(seen_ips.keys())[:_MAX_IPS]
    if not final_ips:
        return []

    client = request.app.state.client
    enrich_tasks = [_enrich_ip(client, ip, session_id) for ip in final_ips]
    results = await asyncio.gather(*enrich_tasks, return_exceptions=True)

    records: list[ThreatCorrelateRecord] = []
    for ip, result in zip(final_ips, results):
        if isinstance(result, ThreatCorrelateRecord):
            result.hostname = seen_ips[ip]
            records.append(result)
        else:
            logger.error("Threat enrichment failed for %s: %s", ip, result)
            records.append(ThreatCorrelateRecord(ip=ip, hostname=seen_ips[ip]))

    return records
