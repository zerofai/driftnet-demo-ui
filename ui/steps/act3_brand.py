import os

import httpx
import streamlit as st

from ui.components.tables import result_table
from ui.components.target_input import api_error_message

_API = os.environ.get("API_BASE_URL", "http://localhost:8000")


def render(session_id: str) -> None:
    if st.button("Back to investigation", key="act3brand_back"):
        st.session_state.page = None
        st.rerun()

    st.header("Typosquat Detection")
    st.caption(
        "Enumerate typosquat and lookalike domain candidates, "
        "then confirm active use with CT logs and FDNS."
    )

    with st.expander("How this works", expanded=False):
        st.markdown(
            """
**What it does:** Uses Driftnet's domain suggestion API to enumerate known domains that share a
common prefix with your brand domain. These are candidate typosquats, lookalikes, and
brand-impersonation domains. You can then select any candidate and run CT Logs or FDNS on it
to determine whether it's actively hosting infrastructure.

**Workflow:**
1. Enter your brand's apex domain (e.g. `example.com`).
2. The suggestion API returns domains sharing the same prefix — these include registered lookalikes
   and related domains observed in Driftnet's dataset.
3. Select a suspicious candidate from the table.
4. Run CT Logs to see if it has ever had a TLS certificate issued — a cert means active use.
5. Run FDNS to see if it currently resolves — live resolution means active hosting.

**Expected outcome:** A table of candidate domains with subdomain and CIDR counts (a high count
suggests active infrastructure). CT and FDNS results confirm whether the domain is in active use
and show what hosts it's serving.

**Next steps:** Any candidate with a recent TLS cert or live DNS resolution warrants a full
investigation: WHOIS for registrant, Port Scan for exposed services, and JARM/JA4TScan if
TLS is present. File a takedown request for confirmed brand-impersonation domains.
            """
        )

    brand_domain = st.text_input(
        "Target domain",
        placeholder="example.com",
        key="act3brand_domain",
        value=st.session_state.get("target", ""),
    )

    if not brand_domain.strip():
        st.info("Enter a target domain above and click Enumerate.")
        return

    prefix = brand_domain.strip().split(".")[0]
    suggest_key = f"act3brand_suggest_{prefix}"

    if st.button("Enumerate Typosquats", key="act3brand_suggest_run"):
        with st.spinner(f"Enumerating candidates for {prefix!r}..."):
            try:
                resp = httpx.get(
                    f"{_API}/suggest/domains",
                    params={"prefix": prefix, "limit": 50},
                    timeout=15,
                )
                resp.raise_for_status()
                st.session_state[suggest_key] = resp.json()
            except httpx.HTTPError as exc:
                st.error(api_error_message(exc))
                st.session_state[suggest_key] = []

    if suggest_key not in st.session_state:
        return

    candidates: list[dict] = st.session_state[suggest_key]

    if not candidates:
        st.info("No domain suggestions returned.")
        return

    # Show candidates — exclude the exact brand domain itself
    filtered = [
        c for c in candidates if c.get("domain_punycode", "") != brand_domain.strip()
    ]
    result_table(filtered, title=f"{len(filtered)} candidate domain(s) found")

    if not filtered:
        return

    st.divider()
    st.subheader("Investigate a candidate")

    display_names = [
        c.get("domain_display", c.get("domain_punycode", "")) for c in filtered
    ]
    selected_display = st.selectbox(
        "Select a candidate domain:",
        display_names,
        key="act3brand_selected",
    )

    # Recover the punycode form for API calls
    selected_idx = (
        display_names.index(selected_display)
        if selected_display in display_names
        else 0
    )
    selected_domain = filtered[selected_idx].get("domain_punycode", selected_display)

    col_ct, col_fdns = st.columns(2)

    ct_key = f"act3brand_ct_{selected_domain}"
    fdns_key = f"act3brand_fdns_{selected_domain}"

    with col_ct:
        if st.button("Run CT Logs", key="act3brand_ct_run", use_container_width=True):
            with st.spinner(f"Fetching CT logs for {selected_domain}..."):
                try:
                    resp = httpx.get(
                        f"{_API}/ct",
                        params={"domain": selected_domain, "session_id": session_id},
                        timeout=60,
                    )
                    resp.raise_for_status()
                    st.session_state[ct_key] = resp.json()
                except httpx.HTTPError as exc:
                    st.error(api_error_message(exc))
                    st.session_state[ct_key] = []

    with col_fdns:
        if st.button("Run FDNS", key="act3brand_fdns_run", use_container_width=True):
            with st.spinner(f"Fetching FDNS for {selected_domain}..."):
                try:
                    resp = httpx.get(
                        f"{_API}/fdns",
                        params={"domain": selected_domain, "session_id": session_id},
                        timeout=60,
                    )
                    resp.raise_for_status()
                    st.session_state[fdns_key] = resp.json()
                except httpx.HTTPError as exc:
                    st.error(api_error_message(exc))
                    st.session_state[fdns_key] = []

    ct_records = st.session_state.get(ct_key)
    fdns_records = st.session_state.get(fdns_key)

    if ct_records is not None:
        result_table(
            ct_records,
            title=f"CT Logs for {selected_domain} ({len(ct_records)} entries)",
        )
        if ct_records:
            st.warning(
                f"Active: {selected_domain} has {len(ct_records)} certificate(s) — "
                "it has been used with TLS."
            )

    if fdns_records is not None:
        result_table(
            fdns_records,
            title=f"FDNS for {selected_domain} ({len(fdns_records)} record(s))",
        )
        live_ips = [ip for r in fdns_records for ip in (r.get("ips") or [])]
        if live_ips:
            st.warning(
                f"Live: {selected_domain} resolves to {len(live_ips)} IP(s) — "
                "this domain is actively hosted."
            )
