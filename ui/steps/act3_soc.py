import os

import httpx
import streamlit as st

from ui.components.tables import result_table
from ui.components.target_input import api_error_message, parse_and_resolve

_API = os.environ.get("API_BASE_URL", "http://localhost:8000")


def render(session_id: str) -> None:
    if st.button("Back to investigation", key="act3soc_back"):
        st.session_state.page = None
        st.rerun()

    st.header("Act 3: SOC Mode")
    st.caption(
        "Investigate a known IOC — get TLS/TCP fingerprints and pivot to related infrastructure via CT logs."
    )

    with st.expander("How this works", expanded=False):
        st.markdown(
            """
**What it does:** Starting from a known indicator of compromise (IP or domain), this mode pulls
JARM and JA4TScan fingerprints for the IP, then uses Certificate Transparency logs to enumerate
cert subjects — providing immediate pivot paths to related infrastructure without active scanning.

**SOC workflow:**
1. Enter a known malicious IP or domain.
2. JARM reveals the TLS stack — compare against known C2 fingerprints.
3. JA4TScan reveals the underlying OS — unusual OS/stack combos are a red flag.
4. CT logs show every cert issued for the domain, including SANs that may reveal campaign
   infrastructure (shared certs covering multiple C2 domains).

**Expected outcome:** TLS and TCP fingerprint hashes that can be pivoted in Driftnet to find all
other hosts with the same stack. CT results show the domain's full cert history including SAN
entries that cluster campaign infrastructure.

**Next steps:** Take a JARM hash and search Driftnet for `jarm-fuzzyhash:<value>` to find all
internet hosts with the same TLS stack. This is the primary technique for C2 infrastructure
clustering.
            """
        )

    raw_target = st.text_input(
        "Target IP or domain",
        placeholder="1.2.3.4  or  malicious.example.com",
        key="act3soc_target",
        value=st.session_state.get("target", ""),
    )

    if not raw_target.strip():
        st.info("Enter a target above and click Run.")
        return

    run_clicked = st.button("Run SOC Analysis", key="act3soc_run")
    target = raw_target.strip()

    # Determine if target is IP or domain
    resolved_ip, _port, original = parse_and_resolve(target)
    is_domain = resolved_ip != target or (original and original != resolved_ip)
    ip_for_fp = resolved_ip if resolved_ip else target

    if resolved_ip and original and original != resolved_ip:
        st.caption(f"Resolved {original} → {resolved_ip}")

    jarm_key = f"act3soc_jarm_{ip_for_fp}"
    ja4t_key = f"act3soc_ja4t_{ip_for_fp}"
    ct_key = f"act3soc_ct_{target}"

    if run_clicked:
        with st.spinner(f"Fetching JARM for {ip_for_fp}..."):
            try:
                resp = httpx.get(
                    f"{_API}/scan/jarm",
                    params={"target": ip_for_fp, "session_id": session_id},
                    timeout=60,
                )
                resp.raise_for_status()
                st.session_state[jarm_key] = resp.json()
            except httpx.HTTPError as exc:
                st.error(api_error_message(exc))
                st.session_state[jarm_key] = []

        with st.spinner(f"Fetching JA4TScan for {ip_for_fp}..."):
            try:
                resp = httpx.get(
                    f"{_API}/scan/ja4tscan",
                    params={"target": ip_for_fp, "session_id": session_id},
                    timeout=60,
                )
                resp.raise_for_status()
                st.session_state[ja4t_key] = resp.json()
            except httpx.HTTPError as exc:
                st.error(api_error_message(exc))
                st.session_state[ja4t_key] = []

        # CT is only meaningful for a domain target
        if is_domain or "." in target:
            domain_for_ct = original if original else target
            with st.spinner(f"Fetching CT logs for {domain_for_ct}..."):
                try:
                    resp = httpx.get(
                        f"{_API}/ct",
                        params={"domain": domain_for_ct, "session_id": session_id},
                        timeout=60,
                    )
                    resp.raise_for_status()
                    st.session_state[ct_key] = resp.json()
                except httpx.HTTPError as exc:
                    st.error(api_error_message(exc))
                    st.session_state[ct_key] = []

    # Results section
    jarm_records: list[dict] = st.session_state.get(jarm_key, [])
    ja4t_records: list[dict] = st.session_state.get(ja4t_key, [])
    ct_records: list[dict] = st.session_state.get(ct_key, [])

    if jarm_key in st.session_state or ja4t_key in st.session_state:
        st.divider()
        col_jarm, col_ja4t = st.columns(2)

        with col_jarm:
            st.subheader("JARM")
            if jarm_records:
                for r in jarm_records:
                    fp = r.get("fingerprint", "")
                    port = r.get("port", "")
                    if fp:
                        st.markdown(f"**Port {port}**")
                        st.code(fp, language=None)
            else:
                st.info("No JARM data.")

        with col_ja4t:
            st.subheader("JA4TScan")
            if ja4t_records:
                for r in ja4t_records:
                    fp = r.get("fingerprint", "")
                    port = r.get("port", "")
                    if fp:
                        st.markdown(f"**Port {port}**")
                        st.code(fp, language=None)
            else:
                st.info("No JA4TScan data.")

    if ct_key in st.session_state:
        st.divider()
        result_table(ct_records, title=f"CT Log entries ({len(ct_records)} found)")
