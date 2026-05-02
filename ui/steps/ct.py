import os

import httpx
import streamlit as st

from ui.components.tables import result_table
from ui.config import STEP_INDICES

_API = os.environ.get("API_BASE_URL", "http://localhost:8000")


def render(session_id: str, domain: str) -> list[dict]:
    st.header("Step 1: Certificate Transparency Logs")
    st.caption(
        "Enumerate subdomains by mining public certificate transparency logs across all major CAs."
    )
    st.write(f"Discovering subdomains for **{domain}** via CT logs.")

    with st.expander("How this works", expanded=False):
        st.markdown(
            """
**What it does:** Searches public Certificate Transparency (CT) logs — the append-only ledger
that every trusted CA must submit new TLS certificates to. Because any cert issued for a subdomain
leaves a permanent entry, CT is one of the most comprehensive subdomain enumeration sources available,
reaching hosts that DNS enumeration and brute-force may miss.

**Technology:** Driftnet indexes hundreds of public CT logs (Google Argon/Xenon, Cloudflare Nimbus,
DigiCert, Let's Encrypt OCSP, etc.) and returns host patterns extracted from certificate Subject
and Subject Alternative Names (SANs). New entries appear within minutes of issuance.

**Expected outcome:** A list of subdomains and wildcard patterns that have ever had a certificate
issued — including staging, dev, internal, and legacy hosts. Wildcard certs (`*.example.com`) indicate
broad infrastructure. Old certs on decommissioned hosts reveal forgotten attack surface.

**Next steps:** Look for sensitive prefixes such as `vpn.`, `dev.`, `admin.`, `internal.`, `stage.`,
or `uat.`. Proceed to **FDNS** to resolve which of these are currently live and find their IP
addresses. After bulk-resolving subdomains, shortcut buttons jump directly to **Threat Correlation**
(JARM + Favicon + JA4TScan + bad-port scan across all IPs) or **CVE Exposure** (bad ports + CVE lookup).
Wildcard and multi-SAN certs are worth expanding manually.
            """
        )

    run = st.button("Run CT Discovery", key="ct_run")
    if run or st.session_state.get("ct_records") is None:
        with st.spinner("Querying CT logs..."):
            try:
                resp = httpx.get(
                    f"{_API}/ct",
                    params={"domain": domain, "session_id": session_id},
                    timeout=60,
                )
                resp.raise_for_status()
                st.session_state.ct_records = resp.json()
            except httpx.HTTPStatusError as exc:
                detail = exc.response.json().get("detail", str(exc))
                st.error(f"API error: {detail}")
                st.session_state.ct_records = []
            except httpx.HTTPError as exc:
                st.error(f"API error: {exc}")
                st.session_state.ct_records = []

    records: list[dict] = st.session_state.get("ct_records", [])
    result_table(records, title=f"Found {len(records)} certificate entries")

    if records:
        subdomains = sorted(
            {r.get("subdomain", "") for r in records if r.get("subdomain")}
        )
        if subdomains:
            st.divider()
            st.subheader("Pivot")
            st.selectbox("Select host:", subdomains, key="ct_pivot_host")
            col_single, col_bulk = st.columns(2)
            with col_single:
                if st.button(
                    "Resolve DNS →",
                    key="ct_fdns_pivot",
                    use_container_width=True,
                    help="Resolve this host via FDNS and pivot to the FDNS step",
                ):
                    st.session_state["pivot_subdomain"] = st.session_state.ct_pivot_host
                    st.session_state.step = STEP_INDICES["FDNS"]
                    st.session_state.page = None
                    st.rerun()
            with col_bulk:
                cap = 50
                # Wildcards (*.example.com) cannot be resolved by FDNS — skip them
                resolvable = [s for s in subdomains if not s.startswith("*")]
                skipped_wildcards = len(subdomains) - len(resolvable)
                batch = resolvable[:cap]
                label = f"Bulk Resolve All ({len(batch)})"
                if st.button(label, key="ct_bulk_resolve", use_container_width=True,
                             help="Resolve all non-wildcard CT subdomains to IPs at once"):
                    if not batch:
                        st.warning("All CT entries are wildcard certificates — no specific hostnames to resolve.")
                    else:
                        note = f"Resolving {len(batch)} hostnames"
                        if skipped_wildcards:
                            note += f" ({skipped_wildcards} wildcard entries skipped)"
                        with st.spinner(note + "…"):
                            try:
                                resp = httpx.get(
                                    f"{_API}/fdns/bulk",
                                    params={
                                        "domains": ",".join(batch),
                                        "session_id": session_id,
                                    },
                                    timeout=120,
                                )
                                resp.raise_for_status()
                                fdns_records = resp.json()
                                st.session_state.fdns_records = fdns_records
                                unique_ips = {
                                    ip
                                    for r in fdns_records
                                    for ip in r.get("ips", [])
                                }
                                msg = (
                                    f"Resolved {len(batch)} hostnames — "
                                    f"{len(fdns_records)} DNS records, "
                                    f"{len(unique_ips)} unique IPs."
                                )
                                if skipped_wildcards:
                                    msg += f" ({skipped_wildcards} wildcards skipped)"
                                st.success(msg)
                                st.session_state["_bulk_resolve_done"] = True
                            except httpx.HTTPError as exc:
                                st.error(f"API error: {exc}")

                if st.session_state.get("_bulk_resolve_done"):
                    goto_col1, goto_col2, goto_col3 = st.columns(3)
                    with goto_col1:
                        if st.button(
                            "→ Port Scan",
                            key="ct_goto_portscan",
                            type="primary",
                            use_container_width=True,
                        ):
                            st.session_state["_bulk_resolve_done"] = False
                            st.session_state.step = STEP_INDICES["Port Scan"]
                            st.session_state.page = None
                            st.rerun()
                    with goto_col2:
                        if st.button(
                            "→ CVE Exposure",
                            key="ct_goto_cve_exposure",
                            use_container_width=True,
                            help="Bulk port scan all IPs and surface CVEs in one step",
                        ):
                            st.session_state["_bulk_resolve_done"] = False
                            st.session_state.page = "CVE Exposure"
                            st.rerun()
                    with goto_col3:
                        if st.button(
                            "→ Threat Correlation",
                            key="ct_goto_threat",
                            use_container_width=True,
                            help="Bulk JARM + Favicon + JA4TScan + bad-port scan across all IPs",
                        ):
                            st.session_state["_bulk_resolve_done"] = False
                            st.session_state.page = "Threat Correlation"
                            st.rerun()

    return records
