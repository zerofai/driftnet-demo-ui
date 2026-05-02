import os

import httpx
import pandas as pd
import streamlit as st

from ui.components.target_input import api_error_message, parse_and_resolve, sanitize_target

_API = os.environ.get("API_BASE_URL", "http://localhost:8000")

_BAD_PORTS: dict[int, str] = {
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

# Representative CVE per port — chosen for demo recognisability and high impact.
_PORT_CVE_MAP: dict[int, str] = {
    22: "CVE-2023-38408",    # OpenSSH: ssh-agent RCE
    3389: "CVE-2019-0708",   # BlueKeep: pre-auth RCE
    5900: "CVE-2006-2369",   # RealVNC: auth bypass
    5432: "CVE-2019-9193",   # PostgreSQL: COPY PROGRAM RCE
    3306: "CVE-2012-2122",   # MySQL: memcmp auth bypass
    27017: "CVE-2019-2389",  # MongoDB: unauth access
    6379: "CVE-2022-0543",   # Redis: Lua sandbox escape
    9200: "CVE-2021-44228",  # Log4Shell (Elasticsearch / Log4j)
}


def _parse_manual(raw: str) -> tuple[list[str], list[str]]:
    """Split manual input into (ips, hostnames)."""
    ips: list[str] = []
    hostnames: list[str] = []
    for part in raw.replace(",", "\n").splitlines():
        t = sanitize_target(part.strip())
        if not t:
            continue
        if t.replace(".", "").replace("/", "").replace(":", "").isdigit():
            ips.append(t)
        else:
            hostnames.append(t)
    return ips, hostnames


def render(session_id: str) -> None:
    st.header("CVE Exposure")
    st.caption(
        "Scan discovered IPs for exposed high-risk services and surface associated CVEs."
    )

    with st.expander("How this works", expanded=False):
        st.markdown(
            """
**What it does:** Takes all IPs from your FDNS results (or entered manually), port-scans them in bulk,
filters to a curated list of high-risk ports, and automatically looks up known CVEs for each exposed
service. One button surfaces your full attack surface exposure across all discovered infrastructure.

**Bad ports scanned:** SSH (22), Telnet (23), RDP (3389), VNC (5900), PostgreSQL (5432), MySQL (3306),
MongoDB (27017), Redis (6379), Elasticsearch (9200), HTTP Alt (8080/8443).

**Expected outcome:** A flat table of IP · Port · Service · CVE with CVSS score, EPSS exploitation
probability, and CISA KEV status. KEV entries are highlighted — these are vulnerabilities actively
exploited in the wild. Zero bad-port findings is a clean signal.

**Next steps:** Escalate any KEV-listed CVEs immediately. Use CVSS + EPSS together: high CVSS + high
EPSS = most likely to be exploited. Cross-reference with JARM to confirm whether the host is
production infrastructure or honeypot.
            """
        )

    # --- Target selection ---
    fdns_records: list[dict] = st.session_state.get("fdns_records") or []
    fdns_ips: list[str] = list(dict.fromkeys(
        ip for r in fdns_records for ip in (r.get("ips") or []) if ip
    ))

    if fdns_ips:
        st.caption(f"Auto-populated: {len(fdns_ips)} IP(s) from FDNS")
    else:
        st.info("No FDNS data yet. Enter targets manually below, or run CT Logs → Bulk Resolve / FDNS first.")

    manual_raw = st.text_area(
        "Additional IPs or hostnames (one per line or comma-separated)",
        placeholder="1.2.3.4  or  sub.example.com",
        key="cve_exposure_manual",
        height=80,
    )

    extra_ips, extra_hostnames = _parse_manual(manual_raw) if manual_raw.strip() else ([], [])

    # Cache key uses all unique target tokens (pre-resolution) so changing input invalidates cache
    all_tokens = list(dict.fromkeys(fdns_ips + extra_ips + extra_hostnames))
    if not all_tokens:
        return

    ip_count = len(fdns_ips) + len(extra_ips)
    btn_label = f"Run CVE Exposure Scan ({ip_count} IP{'s' if ip_count != 1 else ''}"
    if extra_hostnames:
        btn_label += f" + {len(extra_hostnames)} to resolve"
    btn_label += ")"

    cache_key = f"cve_exposure_{'_'.join(sorted(all_tokens))}"
    run = st.button(btn_label, key="cve_exposure_run")

    if run or st.session_state.get(cache_key) is None:
        # Resolve hostnames to IPs
        final_ips: list[str] = list(dict.fromkeys(fdns_ips + extra_ips))
        if extra_hostnames:
            with st.spinner(f"Resolving {len(extra_hostnames)} hostname(s)..."):
                for host in extra_hostnames:
                    resolved, _, msg = parse_and_resolve(host)
                    if resolved:
                        final_ips.append(resolved)
                    else:
                        st.warning(f"Could not resolve '{host}' — skipping.")
            final_ips = list(dict.fromkeys(final_ips))

        if not final_ips:
            st.info("No IPs to scan.")
            return

        # Step 1 — port scan
        with st.spinner(f"Scanning {len(final_ips)} IP(s) for open ports…"):
            try:
                resp = httpx.get(
                    f"{_API}/scan/ports/bulk",
                    params={"ips": ",".join(final_ips), "session_id": session_id},
                    timeout=120,
                )
                resp.raise_for_status()
                port_records: list[dict] = resp.json()
            except httpx.HTTPError as exc:
                st.error(api_error_message(exc))
                return

        bad_records = [r for r in port_records if r.get("port") in _BAD_PORTS]

        if not bad_records:
            st.success(f"No high-risk ports found across {len(final_ips)} IP(s).")
            st.session_state[cache_key] = []
            return

        # Step 2 — fetch CVEs for each unique port that has a mapping
        unique_ports = {r["port"] for r in bad_records if r.get("port") in _PORT_CVE_MAP}
        cve_lookup: dict[int, dict] = {}

        for port in unique_ports:
            cve_id = _PORT_CVE_MAP[port]
            ui_key = f"_cveui:{cve_id}"
            if ui_key in st.session_state:
                cve_lookup[port] = st.session_state[ui_key]
                continue
            with st.spinner(f"CVE lookup: {cve_id}…"):
                try:
                    cve_resp = httpx.get(
                        f"{_API}/ref/cve",
                        params={"id": cve_id, "session_id": session_id},
                        timeout=15,
                    )
                    if cve_resp.status_code == 200:
                        data = cve_resp.json()
                        cve_lookup[port] = data
                        st.session_state[ui_key] = data
                except httpx.HTTPError:
                    pass

        # Step 3 — build result rows
        rows: list[dict] = []
        for r in bad_records:
            port = r.get("port", 0)
            cve = cve_lookup.get(port, {})
            rows.append(
                {
                    "ip": r.get("ip", ""),
                    "port": port,
                    "service": _BAD_PORTS.get(port, r.get("service", "")),
                    "honeypot": r.get("honeypot", False),
                    "cve_id": _PORT_CVE_MAP.get(port, ""),
                    "cvss": cve.get("cvss_score"),
                    "epss": cve.get("epss_score"),
                    "kev": bool(cve.get("kev_date_added")),
                    "kev_date": cve.get("kev_date_added") or "",
                    "summary": (cve.get("summary") or "")[:120],
                }
            )

        # Sort: KEV first, then CVSS descending, then port
        rows.sort(key=lambda x: (not x["kev"], -(x["cvss"] or 0), x["port"]))
        st.session_state[cache_key] = rows

    rows = st.session_state.get(cache_key)
    if rows is None:
        return
    if not rows:
        st.success("No high-risk ports found.")
        return

    kev_count = sum(1 for r in rows if r.get("kev"))
    honeypot_count = sum(1 for r in rows if r.get("honeypot"))

    # Metrics bar
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("IPs scanned", len({r["ip"] for r in rows}))
    m2.metric("Bad ports found", len(rows))
    m3.metric("KEV entries", kev_count)
    m4.metric("Honeypot-flagged", honeypot_count)

    if kev_count:
        st.error(
            f"{kev_count} CVE(s) on the CISA Known Exploited Vulnerabilities list — escalate immediately."
        )
    if honeypot_count:
        st.warning(
            f"{honeypot_count} result(s) on honeypot-flagged hosts — treat findings with caution."
        )

    # Build display table
    df_rows = []
    for r in rows:
        kev_label = f"Yes ({r['kev_date']})" if r.get("kev") else ""
        df_rows.append(
            {
                "IP": r["ip"],
                "Port": r["port"],
                "Service": r["service"],
                "CVE": r["cve_id"],
                "CVSS": r["cvss"] if r.get("cvss") is not None else "",
                "EPSS": f"{r['epss']:.4f}" if r.get("epss") is not None else "",
                "KEV": kev_label,
                "Honeypot": "Yes" if r["honeypot"] else "",
                "Summary": r["summary"],
            }
        )

    df = pd.DataFrame(df_rows)

    def _style_row(row):
        if row.get("KEV"):
            return ["background-color: #ff4b4b33"] * len(row)
        if row.get("Honeypot") == "Yes":
            return ["background-color: #ffa50022"] * len(row)
        return [""] * len(row)

    st.dataframe(
        df.style.apply(_style_row, axis=1),
        use_container_width=True,
        hide_index=True,
    )
