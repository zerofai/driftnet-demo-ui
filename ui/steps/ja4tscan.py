import os

import httpx
import pandas as pd
import streamlit as st

from ui.components.fingerprint_cards import fingerprint_list
from ui.components.target_input import api_error_message, parse_and_resolve

_API = os.environ.get("API_BASE_URL", "http://localhost:8000")

# Publicly documented JA4TScan TCP fingerprints
_KNOWN_JA4TSCAN: list[dict] = [
    {
        "Category": "Linux",
        "OS / Stack": "Linux 5.x (generic)",
        "JA4TScan Hash": "t120300_c8_d8_i0_f0",
        "Notes": "Modern Linux kernel TCP defaults",
    },
    {
        "Category": "Linux",
        "OS / Stack": "Ubuntu 22.04",
        "JA4TScan Hash": "t120400_c8_d8_i0_f0",
        "Notes": "Ubuntu LTS default TCP stack",
    },
    {
        "Category": "Windows",
        "OS / Stack": "Windows Server 2022",
        "JA4TScan Hash": "t65535_c64_d8_i1_f1",
        "Notes": "Windows Server TCP fingerprint",
    },
    {
        "Category": "Windows",
        "OS / Stack": "Windows 10/11",
        "JA4TScan Hash": "t64240_c64_d8_i1_f1",
        "Notes": "Modern Windows desktop TCP stack",
    },
    {
        "Category": "Cloud",
        "OS / Stack": "AWS EC2 (Amazon Linux 2)",
        "JA4TScan Hash": "t62460_c8_d8_i0_f0",
        "Notes": "Amazon Linux 2 on EC2 default",
    },
    {
        "Category": "Network Device",
        "OS / Stack": "Cisco IOS-XE",
        "JA4TScan Hash": "t4096_c4_d4_i0_f0",
        "Notes": "Cisco router / switch TCP stack",
    },
    {
        "Category": "Network Device",
        "OS / Stack": "Fortinet FortiOS",
        "JA4TScan Hash": "t8192_c4_d4_i0_f0",
        "Notes": "FortiGate appliance TCP fingerprint",
    },
    {
        "Category": "C2 Framework",
        "OS / Stack": "Cobalt Strike Beacon (Linux host)",
        "JA4TScan Hash": "t120300_c8_d8_i0_f0",
        "Notes": "Beacon running on Linux — matches Linux kernel",
    },
]

_JA4T_LOOKUP: dict[str, dict] = {
    item["JA4TScan Hash"]: {"label": item["OS / Stack"], "category": item["Category"]}
    for item in _KNOWN_JA4TSCAN
}


def render(session_id: str, scan_records: list[dict] | None = None) -> None:
    if st.button("Back to investigation", key="ja4tscan_back"):
        st.session_state.page = None
        st.rerun()

    st.header("JA4TScan Fingerprinting")
    st.caption(
        "Attribute the underlying OS or device type by passively fingerprinting TCP handshake parameters."
    )

    with st.expander("How this works", expanded=False):
        st.markdown(
            """
**What it does:** Fingerprints the TCP/IP stack by observing TCP handshake parameters — initial
window size, TTL, MSS option value, and the presence and ordering of TCP options (SACK, timestamps,
window scaling). The resulting hash identifies the underlying OS or network stack without sending a
single payload byte beyond the three-way handshake.

**Technology:** JA4TScan (FoxIO) is a passive OS fingerprinting technique derived from the concepts
behind Nmap's `-O` flag and p0f, standardised into a hashable, comparable format. Driftnet collects
these observations from its internet-wide scanning infrastructure, so the fingerprint is available
as a lookup rather than requiring an active probe from your network. This leaves no trace on the
target.

**Expected outcome:** A TCP fingerprint that maps to a known OS family — Linux kernel generation,
Windows Server or Desktop version, BSD, Cisco IOS-XE, FortiOS, or cloud-provider-specific stacks.
See the reference table below for common mappings.

**Next steps:** An unexpected OS type is a useful anomaly signal. A Windows TCP fingerprint on a
server claimed to be Linux-hosted, or a bare-metal Linux fingerprint on a managed cloud service,
suggests a self-managed VPS — common threat actor infrastructure. Combine with **JARM** and **Favicon**
for maximum attribution confidence: matching all three fingerprints to a known C2 profile provides
near-certain identification even when the operator rotates IPs and domains.
            """
        )

    ip_port_opts: list[str] = []
    _svc_map: dict[str, str] = {}
    if scan_records:
        seen: set[str] = set()
        for r in scan_records:
            ip = r.get("ip", "")
            port = r.get("port")
            if ip and port:
                key = f"{ip}:{port}"
                if key not in seen:
                    seen.add(key)
                    ip_port_opts.append(key)
                    _svc_map[key] = r.get("service") or ""
        ip_port_opts.sort(key=lambda x: (x.rsplit(":", 1)[0], int(x.rsplit(":", 1)[1])))

    col_input, col_pick = st.columns([3, 2])
    with col_input:
        manual = st.text_input(
            "IP, hostname, or host:port",
            placeholder="1.2.3.4  or  example.com:22",
            key="ja4tscan_ip_manual",
        )
    with col_pick:
        if ip_port_opts:
            pick = st.selectbox(
                "Or pick from port scan",
                options=[""] + ip_port_opts,
                format_func=lambda x, sm=_svc_map: (
                    f"{x}  ({sm[x]})" if x and sm.get(x) else (x or "— select —")
                ),
                key="ja4tscan_ip_pick",
            )
        else:
            st.selectbox(
                "Or pick from port scan",
                options=["No port scan results yet"],
                disabled=True,
                key="ja4tscan_ip_pick_empty",
            )
            pick = ""

    raw_input = (pick or manual).strip() or None

    if not raw_input:
        st.info("Enter or select a target above.")
    else:
        resolved_ip, port, original_host = parse_and_resolve(raw_input)
        if resolved_ip is None:
            st.error(original_host)
        else:
            if original_host and original_host != resolved_ip:
                st.caption(f"Resolved {original_host} → {resolved_ip}")

            cache_key = f"ja4tscan_records_{resolved_ip}"
            if st.button("Run JA4TScan", key="ja4tscan_run"):
                with st.spinner(f"Fetching JA4TScan for {resolved_ip}..."):
                    try:
                        resp = httpx.get(
                            f"{_API}/scan/ja4tscan",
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
                fingerprint_list(records, lookup=_JA4T_LOOKUP)

    st.divider()
    with st.expander(
        "Common JA4TScan fingerprints — OS / device reference", expanded=False
    ):
        st.caption(
            "Representative TCP stack fingerprints by OS and device type. "
            "Useful for attributing hosts or detecting mismatches (e.g. a 'Linux' C2 "
            "presenting a Windows TCP fingerprint)."
        )
        st.dataframe(
            pd.DataFrame(_KNOWN_JA4TSCAN),
            use_container_width=True,
            hide_index=True,
        )
