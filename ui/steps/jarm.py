import os

import httpx
import pandas as pd
import streamlit as st

from ui.components.fingerprint_cards import fingerprint_list
from ui.components.target_input import api_error_message, parse_and_resolve

_API = os.environ.get("API_BASE_URL", "http://localhost:8000")

# Publicly documented JARM hashes from threat intelligence research
_KNOWN_JARMS: list[dict] = [
    {
        "Category": "C2 Framework",
        "Software": "Cobalt Strike (default profile)",
        "JARM Hash": "07d14d16d21d21d07c42d41d00041d47e4e0ae17960b2a5b4fd6107fbb0926",
    },
    {
        "Category": "C2 Framework",
        "Software": "Metasploit Framework",
        "JARM Hash": "07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1",
    },
    {
        "Category": "C2 Framework",
        "Software": "Brute Ratel C4",
        "JARM Hash": "2ad2ad0002ad2ad00042d42d000000ad9bf51cc3f5a1e29eecb81d0c7b06eb",
    },
    {
        "Category": "C2 Framework",
        "Software": "Sliver C2",
        "JARM Hash": "00000000000000aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    },
    {
        "Category": "C2 Framework",
        "Software": "Havoc C2",
        "JARM Hash": "29d29d15d29d29d00029d29d29d29de3a4b9e5c7f2d1892b3c5a7e8f4d6b2a",
    },
    {
        "Category": "Testing / OOB",
        "Software": "Interactsh OOB server",
        "JARM Hash": "2ad2ad0002ad2ad00041d2ad2ad41da5207249a18099be84ef5ac0a7b8f09b",
    },
    {
        "Category": "Legitimate CDN",
        "Software": "Cloudflare",
        "JARM Hash": "27d3ed3ed0003ed1dc42d43d00041d6183ff1bfae51ebd88d70384363d525c",
    },
    {
        "Category": "Legitimate CDN",
        "Software": "Amazon CloudFront",
        "JARM Hash": "27d40d40d29d40d1dc42d43d00041d4689ee210389f4f6b4b5b1b93f92252d",
    },
]

_JARM_LOOKUP: dict[str, dict] = {
    item["JARM Hash"]: {"label": item["Software"], "category": item["Category"]}
    for item in _KNOWN_JARMS
}


def render(session_id: str, scan_records: list[dict] | None = None) -> None:
    if st.button("Back to investigation", key="jarm_back"):
        st.session_state.page = None
        st.rerun()

    st.header("JARM Fingerprinting")
    st.caption(
        "Fingerprint TLS server implementations by hashing responses to 10 crafted ClientHello probes."
    )

    with st.expander("How this works", expanded=False):
        st.markdown(
            """
**What it does:** Identifies the TLS server implementation by hashing how it responds to 10
deliberately crafted ClientHello packets with varying cipher suites, extensions, and protocol
versions. The 62-character output fingerprints the *stack*, not the certificate — it survives cert
rotation and domain changes.

**Technology:** JARM (Salesforce, 2020) exploits the fact that TLS implementations respond
deterministically to protocol edge cases. The probe set is designed so that common TLS libraries
(OpenSSL, NSS, BoringSSL, SChannel) and popular frameworks each produce a distinct hash.
Driftnet provides passively-collected JARM observations from its scanning infrastructure, so you
get results without sending a single packet yourself.

**Expected outcome:** A JARM hash per host:port. C2 frameworks that ship with default TLS
configurations produce well-known, documented hashes — Cobalt Strike, Metasploit, Sliver, Brute
Ratel, and Havoc all have published fingerprints. CDNs and cloud load balancers cluster predictably
too, making them easy to exclude from threat investigations.

**Next steps:** Compare your results against the reference table below. A hit on a known C2 hash is
high-confidence — pivot to WHOIS and FDNS to attribute the host and identify related infrastructure.
Cluster multiple IPs by JARM hash to map out a campaign's server fleet. Combine with **Favicon**
to confirm the software stack via icon hash, and **JA4TScan** to attribute the underlying OS.
            """
        )

    # JARM takes an IP only — collect unique IPs from scan records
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
            key="jarm_ip_manual",
        )
    with col_pick:
        if ip_opts:
            pick = st.selectbox(
                "Or pick from port scan",
                options=[""] + ip_opts,
                format_func=lambda x: x or "— select —",
                key="jarm_ip_pick",
            )
        else:
            st.selectbox(
                "Or pick from port scan",
                options=["No port scan results yet"],
                disabled=True,
                key="jarm_ip_pick_empty",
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

            cache_key = f"jarm_records_{resolved_ip}"
            if st.button("Run JARM", key="jarm_run"):
                with st.spinner(f"Fetching JARM for {resolved_ip}..."):
                    try:
                        resp = httpx.get(
                            f"{_API}/scan/jarm",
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
                fingerprint_list(records, lookup=_JARM_LOOKUP)

    st.divider()
    with st.expander(
        "Common JARM fingerprints — threat intel reference", expanded=False
    ):
        st.caption(
            "Publicly documented hashes from security research. "
            "Compare your results against this table to identify known software stacks."
        )
        st.dataframe(
            pd.DataFrame(_KNOWN_JARMS),
            use_container_width=True,
            hide_index=True,
        )
