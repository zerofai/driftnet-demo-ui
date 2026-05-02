import os

import httpx
import streamlit as st

from ui.components.pivots import subdomain_selector
from ui.components.tables import result_table
from ui.config import STEP_INDICES

_API = os.environ.get("API_BASE_URL", "http://localhost:8000")


def render(session_id: str, domain: str, ct_records: list[dict]) -> list[dict]:
    st.header("Step 2: Forward DNS Resolution")
    st.caption(
        "Resolve discovered subdomains to current IPs using passive DNS observations from global resolvers."
    )

    with st.expander("How this works", expanded=False):
        st.markdown(
            """
**What it does:** Resolves CT-discovered subdomains against a passive DNS database — a continuously
updated record of real DNS answers observed from millions of recursive resolvers worldwide. Unlike a
live `dig` query, passive DNS captures records even after TTL expiry and shows historical IP
associations alongside current ones.

**Technology:** Driftnet's `domain/fdns` endpoint returns the most recent A/AAAA, NS, and MX
observations. The `most_recent=true` flag collapses historical observations into the latest snapshot
per hostname, reducing noise while preserving attribution data.

**Expected outcome:** A hostname-to-IP map across the target's subdomain space. Reveals cloud provider
footprint (AWS, GCP, Azure, Cloudflare), CDN usage, and **dangling DNS** — subdomains still pointing
to released IP blocks that a third party could claim and use for subdomain takeover.

**Next steps:** Select a resolved IP and proceed to **Port Scan** to enumerate exposed services.
For bulk analysis across all resolved IPs, use **Threat Correlation** (JARM + Favicon + JA4TScan +
bad-port scan in one pass) or **CVE Exposure** (bad ports + CVE lookup) — shortcut buttons appear
below after results load. Flag any subdomains with no A records (CNAME-only, or NXDomain) —
dangling records pointing to cloud services like S3, Heroku, or GitHub Pages are a common
takeover vector worth reporting.
            """
        )

    selected = domain
    if ct_records:
        chosen = subdomain_selector(ct_records, label="Resolve DNS for subdomain:")
        if chosen:
            selected = chosen
    else:
        st.info("No CT records available — using apex domain.")

    run = st.button("Run FDNS Lookup", key="fdns_run")
    cache_key = f"fdns_records_{selected}"
    if run or st.session_state.get(cache_key) is None:
        with st.spinner(f"Resolving DNS for {selected}..."):
            try:
                resp = httpx.get(
                    f"{_API}/fdns",
                    params={"domain": selected, "session_id": session_id},
                    timeout=60,
                )
                resp.raise_for_status()
                st.session_state[cache_key] = resp.json()
            except httpx.HTTPError as exc:
                st.error(f"API error: {exc}")
                st.session_state[cache_key] = []

    records: list[dict] = st.session_state.get(cache_key, [])
    result_table(records, title=f"DNS records for {selected}")

    if records:
        hostname_ips: dict[str, list[str]] = {}
        for r in records:
            h = r.get("hostname", "")
            ips = r.get("ips", [])
            if h and ips:
                hostname_ips[h] = ips

        if hostname_ips:
            st.divider()
            st.markdown("**Next steps**")

            pivot_col, bulk_col = st.columns(2)

            with pivot_col:
                st.caption("Scan a specific host")
                pivot_host = st.selectbox(
                    "Hostname", sorted(hostname_ips.keys()), key="fdns_pivot_host",
                    label_visibility="collapsed",
                )
                ips_for_host = hostname_ips.get(pivot_host, [])
                if ips_for_host:
                    pivot_ip = st.selectbox(
                        "IP", ips_for_host, key=f"fdns_pivot_ip_{pivot_host}",
                        label_visibility="collapsed",
                    )
                    if st.button("→ Port Scan", key="fdns_scan_pivot", use_container_width=True):
                        st.session_state.scan_target_ip = pivot_ip
                        st.session_state.step = STEP_INDICES["Port Scan"]
                        st.session_state.page = None
                        st.rerun()
                else:
                    st.info("No IPs resolved for selected hostname.")

            with bulk_col:
                all_ips = sorted({ip for ips in hostname_ips.values() for ip in ips})
                st.caption(f"Bulk analysis — {len(all_ips)} IP(s)")
                b1, b2 = st.columns(2)
                with b1:
                    if st.button(
                        "→ CVE Exposure",
                        key="fdns_goto_cve",
                        use_container_width=True,
                        help="Port scan all IPs and surface CVEs for exposed services",
                    ):
                        st.session_state.page = "CVE Exposure"
                        st.rerun()
                with b2:
                    if st.button(
                        "→ Threat Correlation",
                        key="fdns_goto_threat",
                        use_container_width=True,
                        help="Bulk JARM + Favicon + JA4TScan + bad-port scan across all IPs",
                    ):
                        st.session_state.page = "Threat Correlation"
                        st.rerun()

    return records
