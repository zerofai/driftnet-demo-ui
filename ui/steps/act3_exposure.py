import os

import httpx
import streamlit as st

from ui.components.tables import result_table
from ui.components.target_input import api_error_message, parse_and_resolve, sanitize_target

_API = os.environ.get("API_BASE_URL", "http://localhost:8000")

_BAD_PORTS = {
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


def render(session_id: str) -> None:
    if st.button("Back to investigation", key="act3exposure_back"):
        st.session_state.page = None
        st.rerun()

    st.header("Act 3: Exposure Scan")
    st.caption(
        "Surface risky exposed services on an IP or CIDR and look up associated CVEs."
    )

    with st.expander("How this works", expanded=False):
        st.markdown(
            """
**What it does:** Runs a port scan against the target and filters results to a curated list of
high-risk ports: management protocols, remote access services, and exposed databases. These findings
represent immediate attack surface that should never be internet-facing in a production environment.

**Workflow:**
1. Enter an IP or CIDR to scan.
2. Review exposed "bad ports" — each is a potential attack surface finding.
3. Click "Look up CVEs" for any port to retrieve CVE data for the service, including CVSS
   score, EPSS probability, and CISA KEV status.

**Bad port criteria:**
- **Remote access:** SSH (22), Telnet (23), RDP (3389), VNC (5900)
- **Databases:** PostgreSQL (5432), MySQL (3306), MongoDB (27017), Redis (6379), Elasticsearch (9200)
- **Web alt ports:** HTTP (8080), HTTPS Alt (8443)

**Expected outcome:** A filtered list of risky open ports with service names. Each finding can be
enriched with CVE data to quantify severity. Honeypot-flagged hosts are highlighted — treat their
data with caution.

**Next steps:** Use CVE CVSS scores and KEV status to prioritise findings by risk. Escalate any KEV-listed CVEs immediately.
            """
        )

    raw_target = st.text_input(
        "Target IP or CIDR",
        placeholder="1.2.3.4  or  1.2.3.0/24",
        key="act3exposure_target",
        value=st.session_state.get("target", ""),
    )

    raw = sanitize_target(raw_target)
    if not raw:
        st.info("Enter a target above and click Run.")
        return

    resolved_ip, _port, original_host = parse_and_resolve(raw)
    if resolved_ip is None:
        st.error(original_host)
        return

    target = resolved_ip
    if original_host and original_host != resolved_ip:
        st.caption(f"Resolved {original_host} → {resolved_ip}")

    scan_key = f"act3exposure_scan_{target}"

    if st.button("Run Port Scan", key="act3exposure_run"):
        with st.spinner(f"Scanning {target}..."):
            try:
                resp = httpx.get(
                    f"{_API}/scan/ports",
                    params={"target": target, "session_id": session_id},
                    timeout=90,
                )
                resp.raise_for_status()
                st.session_state[scan_key] = resp.json()
            except httpx.HTTPError as exc:
                st.error(api_error_message(exc))
                st.session_state[scan_key] = []

    if scan_key not in st.session_state:
        return

    all_records: list[dict] = st.session_state[scan_key]
    bad_records = [r for r in all_records if r.get("port") in _BAD_PORTS]

    if not bad_records:
        st.success("No high-risk ports found on this target.")
        result_table(all_records, title=f"All open ports ({len(all_records)} found)")
        return

    honeypot_count = sum(1 for r in bad_records if r.get("honeypot"))
    if honeypot_count:
        st.warning(
            f"Honeypot flag detected on {honeypot_count} port(s) — treat findings with caution."
        )

    st.subheader(f"High-risk ports found: {len(bad_records)}")

    for r in bad_records:
        port = r.get("port", 0)
        ip = r.get("ip", "")
        service_name = _BAD_PORTS.get(port, r.get("service", ""))
        honeypot = r.get("honeypot", False)
        date = r.get("date", "")

        badge = " **[HONEYPOT]**" if honeypot else ""
        with st.container(border=True):
            hdr_col, cve_col = st.columns([3, 1])
            with hdr_col:
                st.markdown(f"**{ip}:{port}** — {service_name}{badge}")
                if date:
                    st.caption(f"Observed: {date}")
            with cve_col:
                # CVE lookup buttons only make sense for specific well-known services
                cve_map = {
                    22: "CVE-2023-38408",  # OpenSSH recent vuln as a demo suggestion
                    3389: "CVE-2019-0708",  # BlueKeep as a demo suggestion
                    6379: "CVE-2022-0543",  # Redis RCE as a demo suggestion
                    9200: "CVE-2021-44228",  # Log4Shell often appears in Elasticsearch
                }
                suggested_cve = cve_map.get(port, "")
                cve_input_key = f"cve_input_{ip}_{port}"
                cve_result_key = f"cve_result_{ip}_{port}"
                cve_id = st.text_input(
                    "CVE ID",
                    value=st.session_state.get(cve_input_key, suggested_cve),
                    placeholder="CVE-YYYY-NNNNN",
                    key=cve_input_key,
                    label_visibility="collapsed",
                )
                if st.button("Look up CVE", key=f"cve_btn_{ip}_{port}"):
                    if cve_id.strip():
                        with st.spinner(f"Looking up {cve_id}..."):
                            try:
                                cve_resp = httpx.get(
                                    f"{_API}/ref/cve",
                                    params={
                                        "id": cve_id.strip(),
                                        "session_id": session_id,
                                    },
                                    timeout=15,
                                )
                                cve_resp.raise_for_status()
                                st.session_state[cve_result_key] = cve_resp.json()
                            except httpx.HTTPStatusError as exc:
                                if exc.response.status_code == 404:
                                    st.session_state[cve_result_key] = None
                                else:
                                    st.error(api_error_message(exc))
                            except httpx.HTTPError as exc:
                                st.error(api_error_message(exc))

            cve_result = st.session_state.get(cve_result_key, "NOT_FETCHED")
            if cve_result != "NOT_FETCHED":
                if cve_result is None:
                    st.info(f"{cve_id} not found in Driftnet reference data.")
                else:
                    _render_cve(cve_result)


def _render_cve(cve: dict) -> None:
    cve_id = cve.get("id", "")
    cvss = cve.get("cvss_score")
    epss = cve.get("epss_score")
    epss_pct = cve.get("epss_percentile")
    kev_date = cve.get("kev_date_added")
    kev_vendor = cve.get("kev_vendor")
    kev_product = cve.get("kev_product")
    summary = cve.get("summary", "")

    parts = []
    if cvss is not None:
        parts.append(f"CVSS: **{cvss}**")
    if epss is not None:
        pct_str = f" ({epss_pct:.1f}th pct)" if epss_pct else ""
        parts.append(f"EPSS: **{epss:.4f}**{pct_str}")
    if kev_date:
        parts.append(f"**KEV** — added {kev_date}")
        if kev_vendor and kev_product:
            parts.append(f"{kev_vendor} / {kev_product}")

    st.markdown(f"`{cve_id}` " + "  |  ".join(parts))
    if summary:
        st.caption(summary[:300])
