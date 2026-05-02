import os

import httpx
import streamlit as st

from ui.components.target_input import api_error_message, sanitize_target

_API = os.environ.get("API_BASE_URL", "http://localhost:8000")
_MAX_IPS = 20


def _ips_from_fdns(fdns_records: list[dict]) -> tuple[list[str], dict[str, str]]:
    """Returns (unique_ips, ip_to_hostname) from FDNS records."""
    seen: set[str] = set()
    ips: list[str] = []
    ip_to_host: dict[str, str] = {}
    for r in fdns_records:
        hostname = r.get("hostname", "")
        for ip in r.get("ips", []):
            if ip and ip not in seen:
                seen.add(ip)
                ips.append(ip)
                ip_to_host[ip] = hostname
    return ips, ip_to_host


def _hostnames_from_ct(ct_records: list[dict]) -> list[str]:
    """Returns unique subdomains from CT records."""
    seen: set[str] = set()
    hostnames: list[str] = []
    for r in ct_records:
        h = r.get("subdomain", "")
        if h and h not in seen:
            seen.add(h)
            hostnames.append(h)
    return hostnames


def _risk_order(r: dict) -> int:
    if r.get("is_c2"):
        return 0
    if r.get("has_bad_ports"):
        return 1
    if r.get("jarm_label") or r.get("favicon_label") or r.get("ja4tscan_label"):
        return 2
    return 3


def _render_record(r: dict) -> None:
    ip = r.get("ip", "")
    hostname = r.get("hostname") or ""
    is_c2 = r.get("is_c2", False)

    with st.container(border=True):
        title = f"**{ip}**"
        if hostname:
            title += f"  `{hostname}`"
        st.markdown(title)

        # Fingerprint row: JARM | Favicon | JA4TScan
        col_jarm, col_fav, col_ja4t = st.columns(3)

        with col_jarm:
            st.caption("JARM")
            jarm = r.get("jarm")
            jarm_label = r.get("jarm_label")
            jarm_category = r.get("jarm_category", "")
            if jarm:
                st.code(jarm[:16] + "…", language=None)
                if jarm_label:
                    cat = jarm_category.lower()
                    if "c2" in cat:
                        st.error(jarm_label)
                    elif "cdn" in cat or "legitimate" in cat:
                        st.success(jarm_label)
                    else:
                        st.info(jarm_label)
                else:
                    st.caption("No local match")
            else:
                st.caption("No data")

        with col_fav:
            st.caption("Favicon")
            favicon_label = r.get("favicon_label")
            favicon_category = r.get("favicon_category", "")
            if favicon_label:
                cat = favicon_category.lower()
                if "c2" in cat or "implant" in cat:
                    st.error(favicon_label)
                elif "cdn" in cat or "cloud" in cat:
                    st.success(favicon_label)
                else:
                    st.info(favicon_label)
                st.caption(favicon_category)
            elif r.get("favicon_murmur3"):
                st.caption("No match")
            else:
                st.caption("No data")

        with col_ja4t:
            st.caption("OS / Stack (JA4TScan)")
            ja4tscan_label = r.get("ja4tscan_label")
            ja4tscan_category = r.get("ja4tscan_category", "")
            if ja4tscan_label:
                st.markdown(f"**{ja4tscan_label}**")
                st.caption(ja4tscan_category)
            elif r.get("ja4tscan"):
                st.caption("No match")
            else:
                st.caption("No data")

        # Bad ports row
        bad_ports: list[dict] = r.get("bad_ports", [])
        if bad_ports:
            st.caption("Exposed bad ports")
            port_cols = st.columns(min(len(bad_ports), 4))
            for col, p in zip(port_cols, bad_ports):
                with col:
                    svc = p.get("service") or ""
                    st.warning(f":{p['port']}  {svc}")
        else:
            st.caption("Bad ports: none detected")


def render(session_id: str) -> None:
    if st.button("Back to investigation", key="threat_back"):
        st.session_state.page = None
        st.rerun()

    st.header("Threat Correlation")
    st.caption(
        "Bulk JARM + Favicon + JA4TScan + bad-port scan across discovered IPs — "
        "surfaces C2 infrastructure and exposed services in one pass."
    )

    with st.expander("How this works", expanded=False):
        st.markdown(
            """
**What it does:** Takes IPs from the FDNS step (or entered manually) and runs four checks
concurrently on each:

1. **JARM fingerprint** — identifies the TLS stack and flags known C2 frameworks (Cobalt Strike,
   Metasploit, Brute Ratel, Sliver, Havoc).
2. **Favicon hash** — identifies the web application by icon hash. C2 panels and network devices
   often ship with distinctive default favicons operators forget to change.
3. **JA4TScan** — attributes the underlying OS by TCP handshake parameters. Mismatches
   (e.g. a claimed-Linux host with a Windows TCP fingerprint) are anomaly signals.
4. **Bad-port scan** — checks for exposed high-risk services (SSH, RDP, databases, etc.).

All IPs are checked in parallel. Results are cached per-IP in your session so re-running is instant.

**Expected outcome:** A per-IP summary showing all four signals, sorted by risk. C2 framework
matches appear at the top in red. Bad-port findings follow. Clean hosts are listed last.
            """
        )

    fdns_records: list[dict] = st.session_state.get("fdns_records") or []
    ct_records: list[dict] = st.session_state.get("ct_records") or []

    fdns_ips, _ = _ips_from_fdns(fdns_records)
    ct_hostnames = _hostnames_from_ct(ct_records)

    source_parts = []
    if fdns_ips:
        source_parts.append(f"{len(fdns_ips)} IPs from FDNS")
    if ct_hostnames:
        source_parts.append(f"{len(ct_hostnames)} hostnames from CT logs")
    if source_parts:
        st.caption("Auto-populated: " + ", ".join(source_parts))
    else:
        st.info(
            "No data from CT or FDNS steps yet. Enter targets manually below, "
            "or run CT Logs / FDNS first."
        )

    manual_raw = st.text_area(
        "Additional IPs or hostnames (one per line or comma-separated)",
        placeholder="1.2.3.4  or  sub.example.com",
        key="threat_manual_ips",
        height=80,
    )

    extra_ips: list[str] = []
    extra_hostnames: list[str] = []
    if manual_raw.strip():
        for part in manual_raw.replace(",", "\n").splitlines():
            t = sanitize_target(part.strip())
            if not t:
                continue
            if t.replace(".", "").replace("/", "").replace(":", "").isdigit():
                extra_ips.append(t)
            else:
                extra_hostnames.append(t)

    all_ips = list(dict.fromkeys(fdns_ips + extra_ips))
    all_hostnames = list(dict.fromkeys(ct_hostnames + extra_hostnames))

    total = len(all_ips) + len(all_hostnames)
    if total == 0:
        return

    if total > _MAX_IPS:
        st.warning(f"Capped at {_MAX_IPS} targets total — some will be skipped.")

    cache_key = "threat_results_" + "_".join(sorted(all_ips + all_hostnames))

    st.info(
        "Each IP is checked across 4 signals concurrently (JARM, Favicon, JA4TScan, port scan). "
        "Allow 30–90 seconds for a large target set. Results are cached — re-runs are instant."
    )

    label = f"Run Threat Correlation ({total} target{'s' if total != 1 else ''})"
    if st.button(label, key="threat_run"):
        desc = []
        if all_ips:
            desc.append(f"{len(all_ips)} IPs")
        if all_hostnames:
            desc.append(f"{len(all_hostnames)} hostnames (resolving...)")
        with st.spinner("Scanning " + ", ".join(desc) + " — JARM + Favicon + JA4TScan + ports..."):
            try:
                params: dict = {"session_id": session_id}
                if all_ips:
                    params["ips"] = ",".join(all_ips)
                if all_hostnames:
                    params["hostnames"] = ",".join(all_hostnames)
                resp = httpx.get(
                    f"{_API}/threat/correlate",
                    params=params,
                    timeout=180,
                )
                resp.raise_for_status()
                st.session_state[cache_key] = resp.json()
            except httpx.HTTPError as exc:
                st.error(api_error_message(exc))
                return

    results: list[dict] | None = st.session_state.get(cache_key)
    if results is None:
        return

    c2_hits = [r for r in results if r.get("is_c2")]
    bad_port_hits = [r for r in results if r.get("has_bad_ports") and not r.get("is_c2")]
    fp_hits = [
        r for r in results
        if not r.get("is_c2") and not r.get("has_bad_ports")
        and (r.get("jarm_label") or r.get("favicon_label") or r.get("ja4tscan_label"))
    ]

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("IPs scanned", len(results))
    col2.metric("C2 fingerprints", len(c2_hits))
    col3.metric("Bad ports", len(bad_port_hits))
    col4.metric("Other matches", len(fp_hits))

    if c2_hits:
        st.error(
            f"{len(c2_hits)} IP(s) matched known C2 fingerprints — "
            + ", ".join(r.get("ip", "") for r in c2_hits)
        )
    elif bad_port_hits:
        st.warning(f"{len(bad_port_hits)} IP(s) have high-risk ports exposed.")
    elif fp_hits:
        st.info(f"{len(fp_hits)} IP(s) matched known infrastructure fingerprints.")
    else:
        st.success("No C2 fingerprints, bad ports, or known matches detected.")

    st.divider()

    for r in sorted(results, key=_risk_order):
        _render_record(r)
