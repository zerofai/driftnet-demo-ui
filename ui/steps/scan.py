import os

import httpx
import pandas as pd
import streamlit as st

from ui.components.tables import result_table
from ui.components.target_input import sanitize_target

_API = os.environ.get("API_BASE_URL", "http://localhost:8000")


def render(
    session_id: str, fdns_records: list[dict], target: str | None = None
) -> list[dict]:
    st.header("Step 4: Port Scan")
    st.caption(
        "Discover open ports and running services on a target IP or CIDR, with honeypot detection."
    )

    with st.expander("How this works", expanded=False):
        st.markdown(
            """
**What it does:** Enumerates open TCP/UDP ports on the target IP or CIDR and identifies the services
running on them. Also surfaces the **honeypot flag** — a key Driftnet signal that should never be
silently filtered out, because it meaningfully changes how you interpret the results.

**Technology:** Driftnet's `scan/protocols` endpoint draws from passive, continuous internet-wide port
observations rather than active real-time scanning. This means results are near-instant but reflect
the most recently observed state, not a live probe. The honeypot flag is derived from behavioral
heuristics — hosts that respond to an unusually broad port range or exhibit deception-infrastructure
patterns (high-entropy banners, identical responses across ports, etc.).

**Expected outcome:** A table of open ports with inferred service names, protocol, and observation
date. Honeypot-flagged hosts are highlighted with a warning banner. Common high-value findings:
management interfaces exposed to the internet (`22/SSH`, `3389/RDP`, `5900/VNC`), databases
(`3306/MySQL`, `5432/Postgres`, `27017/MongoDB`), and admin panels (`8443`, `9090`, `4443`).

**Next steps:** For exposed management or database ports, use **CVE Exposure** to surface known
vulnerabilities, or **Threat Correlation** to run JARM + Favicon + JA4TScan + bad-port checks across
all IPs in one pass. For a specific host, use **JARM** to fingerprint the TLS stack, **Favicon** to identify
the software by icon hash, and **JA4TScan** to determine the underlying OS. Unexpectedly exposed
management ports are immediate escalation findings. Treat honeypot-flagged hosts with caution —
their service data may be intentionally misleading.
            """
        )

    # Collect IPs from FDNS records
    _fdns_ips: list[str] = sorted(
        {ip for r in fdns_records for ip in (r.get("ips") or []) if ip}
    )

    # Reverse map: ip → first hostname from FDNS (for display only)
    _ip_host: dict[str, str] = {}
    for _r in fdns_records:
        _h = _r.get("hostname", "")
        for _ip in (_r.get("ips") or []):
            if _ip and _h and _ip not in _ip_host:
                _ip_host[_ip] = _h

    # Show a ready hint if FDNS data exists but no scan has been run yet
    if _fdns_ips:
        any_scanned = any(
            st.session_state.get(f"scan_records_{ip}") is not None
            for ip in _fdns_ips
        ) or st.session_state.get(f"scan_records_all_{'_'.join(sorted(_fdns_ips))}") is not None
        if not any_scanned:
            st.info(f"{len(_fdns_ips)} IP(s) from FDNS ready — select an IP below and run the scan.")

    _sources: list[str] = []
    if _fdns_ips:
        _sources.append("FDNS results")
    _sources.append("Enter manually")

    if len(_sources) > 1:
        source = st.radio(
            "Target source:",
            _sources,
            horizontal=True,
            key="scan_source",
        )
    else:
        source = _sources[0]

    _ALL = "All IPs"

    if source == "FDNS results":
        ip_options = ([_ALL] + _fdns_ips) if len(_fdns_ips) > 1 else _fdns_ips
        selected_ip = st.selectbox(
            "Select IP to scan:",
            ip_options,
            key="scan_fdns_ip",
            format_func=lambda x: x if x == _ALL else (
                f"{x}  —  {_ip_host[x]}" if x in _ip_host else x
            ),
        )
    else:
        selected_ip = sanitize_target(
            st.text_input(
                "Enter IP or CIDR to scan:",
                value=target or "",
                key="scan_manual_ip",
            )
        ) or None

    if not selected_ip:
        st.info("Select or enter a target IP to continue.")
        return []

    scan_all = selected_ip == _ALL

    if scan_all:
        run = st.button(f"Run Port Scan (All {len(_fdns_ips)} IPs)", key="scan_run")
        cache_key = f"scan_records_all_{'_'.join(sorted(_fdns_ips))}"
        if run or st.session_state.get(cache_key) is None:
            with st.spinner(f"Scanning {len(_fdns_ips)} IPs concurrently…"):
                try:
                    resp = httpx.get(
                        f"{_API}/scan/ports/bulk",
                        params={
                            "ips": ",".join(_fdns_ips),
                            "session_id": session_id,
                        },
                        timeout=120,
                    )
                    resp.raise_for_status()
                    st.session_state[cache_key] = resp.json()
                except httpx.HTTPError as exc:
                    st.error(f"API error: {exc}")
                    st.session_state[cache_key] = []

        records: list[dict] = st.session_state.get(cache_key, [])

        if cache_key in st.session_state:
            honeypot_count = sum(1 for r in records if r.get("honeypot"))
            if honeypot_count:
                st.warning(f"Honeypot flag detected on {honeypot_count} port(s).")

            # --- Port summary ---
            port_index: dict[int, dict] = {}
            for r in records:
                p = r.get("port")
                if not p:
                    continue
                if p not in port_index:
                    port_index[p] = {"service": r.get("service") or "", "ips": []}
                ip = r.get("ip", "")
                if ip and ip not in port_index[p]["ips"]:
                    port_index[p]["ips"].append(ip)

            if port_index:
                summary_rows = [
                    {
                        "Port": p,
                        "Service": meta["service"],
                        "IPs with this port": len(meta["ips"]),
                    }
                    for p, meta in sorted(port_index.items())
                ]
                st.subheader("Port summary")
                st.dataframe(
                    pd.DataFrame(summary_rows),
                    use_container_width=True,
                    hide_index=True,
                )

                port_options = sorted(port_index.keys())
                port_labels = {
                    p: f":{p}  {port_index[p]['service']}  ({len(port_index[p]['ips'])} IP{'s' if len(port_index[p]['ips']) != 1 else ''})"
                    for p in port_options
                }
                selected_port = st.selectbox(
                    "Filter by port",
                    options=[None] + port_options,
                    format_func=lambda p: "Show all IPs" if p is None else port_labels[p],
                    key="scan_bulk_port_filter",
                )

                if selected_port is not None:
                    matched_ips = port_index[selected_port]["ips"]
                    svc = port_index[selected_port]["service"]
                    label = f":{selected_port} {svc}".strip()
                    st.caption(f"{len(matched_ips)} IP(s) with port {label} open")
                    st.dataframe(
                        pd.DataFrame([
                            {"IP": ip, "Hostname": _ip_host.get(ip, "")}
                            for ip in sorted(matched_ips)
                        ]),
                        use_container_width=True,
                        hide_index=True,
                    )
                    st.divider()

            # --- Per-IP sections ---
            ip_groups: dict[str, list[dict]] = {}
            for r in records:
                ip_groups.setdefault(r.get("ip", "unknown"), []).append(r)

            # If a port filter is active, show only matching IPs
            display_ips = (
                sorted(port_index[selected_port]["ips"])
                if selected_port is not None
                else sorted(ip_groups.keys())
            )

            for ip in display_ips:
                ip_records = ip_groups.get(ip, [])
                hdr_col, btn_col = st.columns([5, 1])
                with hdr_col:
                    hostname = _ip_host.get(ip, "")
                    st.subheader(f"{ip}  —  {hostname}" if hostname else ip)
                with btn_col:
                    if st.button(
                        "Investigate →",
                        key=f"scan_use_ip_{ip}",
                        use_container_width=True,
                        help="Set this IP in the further investigation picker below",
                    ):
                        st.session_state["scan_bulk_fp_ip"] = ip
                        st.rerun()
                result_table(ip_records, highlight_col="honeypot")
    else:
        run = st.button("Run Port Scan", key="scan_run")
        cache_key = f"scan_records_{selected_ip}"
        if run or st.session_state.get(cache_key) is None:
            with st.spinner(f"Scanning {selected_ip}..."):
                try:
                    resp = httpx.get(
                        f"{_API}/scan/ports",
                        params={"target": selected_ip, "session_id": session_id},
                        timeout=90,
                    )
                    resp.raise_for_status()
                    st.session_state[cache_key] = resp.json()
                except httpx.HTTPError as exc:
                    st.error(f"API error: {exc}")
                    st.session_state[cache_key] = []

        records = st.session_state.get(cache_key, [])

        honeypot_count = sum(1 for r in records if r.get("honeypot"))
        if honeypot_count:
            st.warning(f"Honeypot flag detected on {honeypot_count} port(s).")

        _hostname = _ip_host.get(selected_ip, "")
        _title = f"Open ports on {selected_ip}" + (f"  —  {_hostname}" if _hostname else "")
        result_table(records, title=_title, highlight_col="honeypot")

    if records:
        st.divider()
        # JA4TScan picker uses ip:port combos, so pre-fill its manual text input instead.
        _fp_ip_keys = {
            "JARM": "jarm_ip_pick",
            "Favicon": "favicon_ip_pick",
            "JA4TScan": "ja4tscan_ip_manual",
        }

        st.markdown("**Further investigation**")

        if scan_all:
            scanned_ips = sorted({r.get("ip", "") for r in records if r.get("ip")})
            total_ports = len(records)
            honeypots = sum(1 for r in records if r.get("honeypot"))

            # Row 1: bulk analysis tools
            st.caption(
                f"{len(scanned_ips)} IPs · {total_ports} ports"
                + (f" · {honeypots} honeypot(s)" if honeypots else "")
            )
            bulk_cols = st.columns(2)
            with bulk_cols[0]:
                if st.button(
                    "→ Threat Correlation",
                    key="scan_to_threat",
                    use_container_width=True,
                    help="Bulk JARM + Favicon + JA4TScan + bad-port analysis across all scanned IPs",
                ):
                    st.session_state.page = "Threat Correlation"
                    st.session_state.act3_mode = None
                    st.rerun()
            with bulk_cols[1]:
                if st.button(
                    "→ CVE Exposure",
                    key="scan_to_cve",
                    use_container_width=True,
                    help="Port scan all IPs and surface CVEs for exposed services",
                ):
                    st.session_state.page = "CVE Exposure"
                    st.rerun()

            # Row 2: individual fingerprint tools for a specific IP
            st.caption("Investigate a specific host")
            fp_ip = st.selectbox(
                "Pick IP", scanned_ips, key="scan_bulk_fp_ip",
                label_visibility="collapsed",
                format_func=lambda x: f"{x}  —  {_ip_host[x]}" if x in _ip_host else x,
            )
            fp_cols = st.columns(3)
            for col, (name, hint) in zip(fp_cols, [
                ("JARM", "TLS stack"),
                ("Favicon", "Favicon hash"),
                ("JA4TScan", "OS / TCP"),
            ]):
                with col:
                    st.caption(hint)
                    if st.button(name, key=f"scan_bulk_fp_{name}", use_container_width=True):
                        st.session_state[_fp_ip_keys[name]] = fp_ip
                        st.session_state.page = name
                        st.rerun()

        else:
            # Single IP mode
            # Row 1: bulk analysis tools (operate on all FDNS IPs)
            bulk_cols = st.columns(2)
            with bulk_cols[0]:
                if st.button(
                    "→ Threat Correlation",
                    key="scan_to_threat",
                    use_container_width=True,
                    help="Bulk JARM + Favicon + JA4TScan + bad-port analysis across all FDNS IPs",
                ):
                    st.session_state.page = "Threat Correlation"
                    st.session_state.act3_mode = None
                    st.rerun()
            with bulk_cols[1]:
                if st.button(
                    "→ CVE Exposure",
                    key="scan_to_cve",
                    use_container_width=True,
                    help="Surface CVEs for all FDNS-resolved IPs",
                ):
                    st.session_state.page = "CVE Exposure"
                    st.rerun()

            # Row 2: individual fingerprint tools for this IP
            st.caption(f"Fingerprint {selected_ip}")
            fp_cols = st.columns(3)
            for col, (name, hint) in zip(fp_cols, [
                ("JARM", "TLS stack"),
                ("Favicon", "Favicon hash"),
                ("JA4TScan", "OS / TCP"),
            ]):
                with col:
                    st.caption(hint)
                    if st.button(
                        f"→ {name}", key=f"scan_fp_{name}", use_container_width=True
                    ):
                        st.session_state[_fp_ip_keys[name]] = selected_ip
                        st.session_state.page = name
                        st.rerun()

    return records
