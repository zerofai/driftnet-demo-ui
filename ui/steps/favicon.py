import os

import httpx
import streamlit as st

from ui.components.target_input import api_error_message, parse_and_resolve

_API = os.environ.get("API_BASE_URL", "http://localhost:8000")

# Well-known favicon murmur3 hashes from public threat intelligence
_KNOWN_FAVICONS: list[dict] = [
    {
        "Category": "C2 / Implant",
        "Software": "Cobalt Strike default favicon",
        "Murmur3": "-1679806590",
        "Notes": "Default Cobalt Strike team server favicon",
    },
    {
        "Category": "C2 / Implant",
        "Software": "Metasploit Pro",
        "Murmur3": "116323821",
        "Notes": "Default Metasploit Pro web console favicon",
    },
    {
        "Category": "Network Device",
        "Software": "Fortinet FortiGate",
        "Murmur3": "1448093194",
        "Notes": "FortiGate admin panel favicon",
    },
    {
        "Category": "Network Device",
        "Software": "Cisco ASA (ASDM)",
        "Murmur3": "-553312614",
        "Notes": "Cisco Adaptive Security Device Manager favicon",
    },
    {
        "Category": "Remote Access",
        "Software": "Citrix Gateway",
        "Murmur3": "1501462830",
        "Notes": "Citrix NetScaler / Gateway login favicon",
    },
    {
        "Category": "Remote Access",
        "Software": "Pulse Secure VPN",
        "Murmur3": "973528479",
        "Notes": "Pulse Connect Secure login page favicon",
    },
    {
        "Category": "Monitoring",
        "Software": "Grafana",
        "Murmur3": "1148003507",
        "Notes": "Default Grafana dashboard favicon",
    },
    {
        "Category": "Cloud / CDN",
        "Software": "Cloudflare error page",
        "Murmur3": "-335242539",
        "Notes": "Cloudflare 1xxx error page favicon",
    },
]

_FAVICON_LOOKUP: dict[str, dict] = {
    item["Murmur3"]: {"label": item["Software"], "category": item["Category"]}
    for item in _KNOWN_FAVICONS
}


def _favicon_card(record: dict) -> None:
    ip = record.get("ip", "")
    port = record.get("port", "")
    url = record.get("url", "")
    sha1 = record.get("sha1", "")
    murmur3 = record.get("murmur3", "")
    entity = record.get("entity", "")
    asn = record.get("asn", "")
    geo_area = record.get("geo_area", "")
    geo_country = record.get("geo_country", "")
    date = record.get("date", "")

    with st.container(border=True):
        cols = st.columns([1, 3])
        with cols[0]:
            st.markdown(f"**{ip}:{port}**")
            if date:
                st.caption(f"Observed: {date}")
            if entity:
                st.caption(entity)
            if asn:
                st.caption(asn)
            if geo_area or geo_country:
                geo = geo_area or ""
                if geo_country and geo_country not in geo:
                    geo = f"{geo} ({geo_country})" if geo else geo_country
                st.caption(geo)
        with cols[1]:
            if url:
                st.caption(f"URL: `{url}`")
            if sha1:
                st.markdown("**SHA1**")
                st.code(sha1, language=None)
            if murmur3:
                st.markdown("**Murmur3** *(Shodan-compatible)*")
                st.code(murmur3, language=None)
                match = _FAVICON_LOOKUP.get(str(murmur3))
                if match:
                    label = match.get("label", "")
                    category = match.get("category", "")
                    cat_lower = category.lower()
                    display = f"**{label}** — {category}" if category else f"**{label}**"
                    if "c2" in cat_lower or "implant" in cat_lower:
                        st.error(f"Known match: {display}")
                    elif "cloud" in cat_lower or "cdn" in cat_lower:
                        st.success(f"Known match: {display}")
                    else:
                        st.info(f"Known match: {display}")


def render(session_id: str, scan_records: list[dict] | None = None) -> None:
    if st.button("Back to investigation", key="favicon_back"):
        st.session_state.page = None
        st.rerun()

    st.header("Favicon Fingerprinting")
    st.caption(
        "Identify web services and infrastructure by hashing the favicon served at each IP — "
        "a stable fingerprint that survives cert rotation and domain changes."
    )

    with st.expander("How this works", expanded=False):
        st.markdown(
            """
**What it does:** Fetches the favicon (`/favicon.ico` and any linked icon) served at each
scanned IP and port, then stores SHA1, SHA256, MD5, and Murmur3 (Shodan-compatible) hashes.
Because favicons are often bundled with the application framework rather than configured by
the operator, they are highly stable fingerprints — C2 operators who rotate IPs and domains
frequently forget to change the default favicon.

**Technology:** Driftnet's `scan/favicons` endpoint draws from its internet-wide passive scan
infrastructure. The Murmur3 hash is the same algorithm used by Shodan's `http.favicon.hash`
field, so hashes are directly comparable and cross-referenceable. Querying by IP returns all
favicon observations associated with that host across all scanned ports.

**Expected outcome:** One card per favicon observation, showing the URL path, SHA1, and Murmur3
hash. A match against a known C2 or appliance hash (see reference table below) immediately
identifies the software stack without any active probing.

**Next steps:** Use the Murmur3 hash to search Driftnet for all other internet hosts serving the
same favicon — this clusters C2 infrastructure, exposed management panels, and vendor-specific
devices across the entire scanned internet. Combine with **JARM** for TLS stack confirmation and
**JA4TScan** for OS attribution.
            """
        )

    # Collect unique IPs from scan records
    ip_opts: list[str] = []
    if scan_records:
        seen: set[str] = set()
        for r in scan_records:
            ip = r.get("ip", "")
            if ip and ip not in seen:
                seen.add(ip)
                ip_opts.append(ip)
        ip_opts.sort()

    col_input, col_pick = st.columns([3, 2])
    with col_input:
        manual = st.text_input(
            "IP or hostname",
            placeholder="1.2.3.4  or  1.2.3.0/24",
            key="favicon_ip_manual",
        )
    with col_pick:
        if ip_opts:
            pick = st.selectbox(
                "Or pick from port scan",
                options=[""] + ip_opts,
                format_func=lambda x: x or "— select —",
                key="favicon_ip_pick",
            )
        else:
            st.selectbox(
                "Or pick from port scan",
                options=["No port scan results yet"],
                disabled=True,
                key="favicon_ip_pick_empty",
            )
            pick = ""

    raw_input = (pick or manual).strip() or None

    if not raw_input:
        st.info("Enter or select a target above.")
    else:
        resolved_ip, _port, original_host = parse_and_resolve(raw_input)
        if resolved_ip is None:
            st.error(original_host)
        else:
            if original_host and original_host != resolved_ip:
                st.caption(f"Resolved {original_host} → {resolved_ip}")

            cache_key = f"favicon_records_{resolved_ip}"
            if st.button("Run Favicon Lookup", key="favicon_run"):
                with st.spinner(f"Fetching favicons for {resolved_ip}..."):
                    try:
                        resp = httpx.get(
                            f"{_API}/scan/favicons",
                            params={"target": resolved_ip, "session_id": session_id},
                            timeout=60,
                        )
                        resp.raise_for_status()
                        st.session_state[cache_key] = resp.json()
                    except httpx.HTTPError as exc:
                        st.error(api_error_message(exc))
                        st.session_state[cache_key] = []

            records: list[dict] = st.session_state.get(cache_key, [])
            if cache_key in st.session_state:
                if not records:
                    st.info("No favicon observations found.")
                else:
                    st.caption(f"{len(records)} favicon observation(s)")
                    for r in records:
                        _favicon_card(r)

    st.divider()
    import pandas as pd

    with st.expander("Known favicon hashes — threat intel reference", expanded=False):
        st.caption(
            "Murmur3 hashes are Shodan-compatible (`http.favicon.hash`). "
            "A match identifies the software stack without active probing."
        )
        st.dataframe(
            pd.DataFrame(_KNOWN_FAVICONS),
            use_container_width=True,
            hide_index=True,
        )
