"""
Env vars:
  API_BASE_URL  (optional, default http://localhost:8000)
  DRIFTNET_API_TOKEN is NOT read here — UI never calls Driftnet directly.
"""

import sys
from pathlib import Path

# Streamlit adds ui/ to sys.path, not the project root — fix that.
sys.path.insert(0, str(Path(__file__).parent.parent))

import os
import uuid

import httpx
import streamlit as st

from ui.components.target_input import sanitize_target
from ui.config import ACT3_MODES, ANALYSIS_TOOLS, FINGERPRINT_PAGES, STEP_INDICES, STEPS
from ui.steps import ct, favicon, fdns, ja4tscan, jarm, scan, whois
from ui.steps import act3_brand, act3_exposure, act3_soc
from ui.steps import threat_correlate, cve_exposure

_API = os.environ.get("API_BASE_URL", "http://localhost:8000")


def _init_session() -> None:
    if "session_id" not in st.session_state:
        st.session_state.session_id = str(uuid.uuid4())
    if "step" not in st.session_state:
        st.session_state.step = 0
    if "page" not in st.session_state:
        st.session_state.page = None  # None = guided step flow; str = special page
    if "target" not in st.session_state:
        st.session_state.target = ""
    if "is_ip" not in st.session_state:
        st.session_state.is_ip = False
    if "act3_mode" not in st.session_state:
        st.session_state.act3_mode = None
    for key in ("ct_records", "fdns_records", "whois_records", "scan_records"):
        if key not in st.session_state:
            st.session_state[key] = None


def _fetch_quota(session_id: str) -> dict | None:
    try:
        resp = httpx.get(
            f"{_API}/admin/quota",
            params={"session_id": session_id},
            timeout=10,
        )
        resp.raise_for_status()
        return resp.json()
    except httpx.HTTPError:
        return None


def _fetch_token_info() -> dict | None:
    try:
        resp = httpx.get(f"{_API}/admin/token-info", timeout=5)
        resp.raise_for_status()
        return resp.json()
    except httpx.HTTPError:
        return None


def _update_token(token: str) -> bool:
    try:
        resp = httpx.put(f"{_API}/admin/token", json={"token": token}, timeout=10)
        resp.raise_for_status()
        return True
    except httpx.HTTPError:
        return False


def _validate_token() -> dict | None:
    try:
        resp = httpx.get(f"{_API}/admin/validate", timeout=15)
        resp.raise_for_status()
        return resp.json()
    except httpx.HTTPError:
        return None


def _sidebar(session_id: str) -> None:
    st.sidebar.title("Driftnet Demo")
    st.sidebar.caption(f"Session: `{session_id[:8]}...`")

    # --- Token ---
    token_info = _fetch_token_info()
    if token_info and token_info.get("is_set"):
        st.sidebar.caption(f"Token: `{token_info['prefix']}`")
    else:
        st.sidebar.warning("No API token set")

    with st.sidebar.expander("API Token"):
        new_tok = st.text_input(
            "Token",
            type="password",
            key="sidebar_token_input",
            placeholder="Paste token here...",
            label_visibility="collapsed",
        )
        btn_col1, btn_col2 = st.columns(2)
        with btn_col1:
            if st.button("Set Token", key="set_token_btn", use_container_width=True):
                if _update_token(new_tok.strip() if new_tok else ""):
                    st.session_state.pop("token_validate_result", None)
                    st.rerun()
        with btn_col2:
            if st.button(
                "Validate", key="validate_token_btn", use_container_width=True
            ):
                result = _validate_token()
                st.session_state.token_validate_result = result
                st.rerun()

        res = st.session_state.get("token_validate_result")
        if res is not None:
            if res.get("valid"):
                msg_parts = [res.get("message", "Valid")]
                if res.get("username"):
                    msg_parts.append(f"User: {res['username']}")
                if res.get("quota_remaining") is not None:
                    msg_parts.append(f"Quota: {res['quota_remaining']}")
                st.success("  \n".join(msg_parts))
            else:
                st.error(res.get("message", "Invalid token"))

    st.sidebar.divider()

    # --- Target ---
    current_target = st.session_state.get("target", "")
    if current_target:
        st.sidebar.caption(f"Target: `{current_target}`")
    else:
        st.sidebar.warning("No target set")

    with st.sidebar.expander("Set Target", expanded=not bool(current_target)):
        new_target = st.text_input(
            "Domain or IP CIDR",
            placeholder="example.com  or  1.2.3.0/24",
            key="sidebar_target_input",
            label_visibility="collapsed",
        )
        if st.button(
            "Set Target",
            key="sidebar_set_target_btn",
            disabled=not bool(new_target),
            use_container_width=True,
        ):
            t = sanitize_target(new_target)
            is_ip = bool(t) and (
                t.replace(".", "").replace("/", "").isdigit() or ":" in t
            )
            st.session_state.target = t
            st.session_state.is_ip = is_ip
            if not st.session_state.get("step_manually_set"):
                st.session_state.step = STEP_INDICES["Port Scan"] if is_ip else 0
            st.session_state.page = None
            st.session_state.act3_mode = None
            st.rerun()

    st.sidebar.divider()

    # --- Quota ---
    quota = _fetch_quota(session_id)
    quota_remaining: int | None = None
    if quota:
        remaining = quota.get("remaining", -1)
        if remaining == -1:
            st.sidebar.caption("Quota unavailable")
        else:
            quota_remaining = remaining
            total = quota.get("total")
            label = f"Quota: **{remaining}**"
            if total:
                label += f" / {total}"
            st.sidebar.markdown(label)
            if remaining < 50:
                st.sidebar.error("Quota low — destructive pivots disabled.")
    else:
        st.sidebar.caption("Quota unavailable")

    # Stash quota for use in the step router
    st.session_state["_quota_remaining"] = quota_remaining

    st.sidebar.divider()

    # --- Investigation steps ---
    st.sidebar.markdown("**Investigation steps**")
    current_page = st.session_state.get("page")
    for i, name in enumerate(STEPS):
        is_current = (
            current_page is None
            and st.session_state.act3_mode is None
            and i == st.session_state.step
        )
        done = current_target and i < st.session_state.step
        prefix = "✓ " if done else ("→ " if is_current else "   ")
        if st.sidebar.button(
            f"{prefix}{name}",
            key=f"nav_{i}",
            use_container_width=True,
            type="primary" if is_current else "secondary",
        ):
            st.session_state.step = i
            st.session_state.page = None
            st.session_state.act3_mode = None
            st.session_state.step_manually_set = True
            st.rerun()

    st.sidebar.divider()

    # --- Fingerprint tools ---
    st.sidebar.markdown("**Fingerprint tools**")
    for name in FINGERPRINT_PAGES:
        is_active = current_page == name
        if st.sidebar.button(
            name,
            key=f"fp_nav_{name}",
            use_container_width=True,
            type="primary" if is_active else "secondary",
        ):
            st.session_state.page = name
            st.session_state.act3_mode = None
            st.rerun()

    st.sidebar.divider()

    # --- Act 3 modes ---
    st.sidebar.markdown("**Act 3 modes**")
    for mode in ACT3_MODES:
        is_active = st.session_state.act3_mode == mode
        if st.sidebar.button(
            mode,
            key=f"act3_nav_{mode}",
            use_container_width=True,
            type="primary" if is_active else "secondary",
        ):
            st.session_state.act3_mode = mode
            st.session_state.page = None
            st.rerun()

    st.sidebar.divider()

    # --- Analysis tools ---
    st.sidebar.markdown("**Analysis**")
    for tool in ANALYSIS_TOOLS:
        is_active = current_page == tool
        if st.sidebar.button(
            tool,
            key=f"analysis_nav_{tool}",
            use_container_width=True,
            type="primary" if is_active else "secondary",
        ):
            st.session_state.page = tool
            st.session_state.act3_mode = None
            st.rerun()

    st.sidebar.divider()

    if st.sidebar.button("Reset session", key="reset"):
        try:
            httpx.delete(f"{_API}/session/{session_id}", timeout=5)
        except httpx.HTTPError:
            pass
        for key in list(st.session_state.keys()):
            del st.session_state[key]
        st.rerun()


def _render_fingerprint_page(page: str, session_id: str) -> None:
    scan_records = st.session_state.scan_records or []
    if page == "JARM":
        jarm.render(session_id, scan_records=scan_records)
    elif page == "Favicon":
        favicon.render(session_id, scan_records=scan_records)
    elif page == "JA4TScan":
        ja4tscan.render(session_id, scan_records=scan_records)


def _render_act3_page(mode: str, session_id: str) -> None:
    if mode == "SOC":
        act3_soc.render(session_id)
    elif mode == "Exposure Scan":
        act3_exposure.render(session_id)
    elif mode == "Typosquat Detection":
        act3_brand.render(session_id)


def _no_target_placeholder(step: int) -> None:
    step_name = STEPS[step] if 0 <= step < len(STEPS) else "this step"
    st.header(f"Step {step + 1}: {step_name}" if step < len(STEPS) else step_name)

    if step == 0:
        st.markdown(
            """
Welcome to the **Driftnet Demo** — an interactive walkthrough of internet intelligence
capabilities across the full attack surface investigation lifecycle.

**Enter a domain or IP CIDR in the sidebar to begin.**

---

### What you can explore in this demo

| Capability | What it shows |
|---|---|
| **CT Logs** | Subdomain discovery via certificate transparency — every cert ever issued for a domain |
| **FDNS** | Passive DNS resolution — current and historical IP associations for discovered subdomains |
| **WHOIS** | Registrar, registration dates, nameservers, and registrant org |
| **Port Scan** | Open ports and services with honeypot detection |
| **JARM** | TLS stack fingerprinting — identifies C2 frameworks by their TLS handshake signature |
| **Favicon** | Favicon hash fingerprinting — identifies software and infrastructure by icon hash |
| **JA4TScan** | TCP stack fingerprinting — attributes underlying OS or device type |
| **CVE Lookup** | CVSS, EPSS, and CISA KEV status for vulnerabilities found on exposed services |
| **Threat Correlation** | Bulk JARM + Favicon + JA4TScan + bad-port scan across all discovered IPs — flags C2 frameworks, implants, and exposed services |
| **CVE Exposure** | Bulk port scan all IPs, filter to high-risk ports, auto-fetch CVEs with CVSS / EPSS / KEV status |
| **Typosquat Detection** | Enumerate lookalike domain candidates and confirm active use via CT logs and FDNS |

---

### There's much more on [driftnet.io](https://driftnet.io/)

This demo covers a focused investigation workflow. Driftnet's full platform includes:

- **HTML body search** — search the full text of HTTP responses across the scanned internet,
  useful for identifying ransomware campaign infrastructure, phishing kits, and malware C2 panels
- **WHOIS reverse lookup** — pivot from a registrant org or email to all domains they have ever registered
- **BGP / ASN intelligence** — map IP ranges to autonomous systems and track routing changes
- **Historical observations** — full time-series of port, certificate, and DNS changes per host
- **DQL query language** — combine any field across datasets with boolean logic for precise hunting

Visit **[driftnet.io](https://driftnet.io/)** to explore the full API and platform.
            """
        )
    else:
        st.info("Set a target domain or IP CIDR in the sidebar to run this step.")


def main() -> None:
    st.set_page_config(page_title="Driftnet Demo", layout="wide")
    _init_session()

    session_id: str = st.session_state.session_id
    _sidebar(session_id)

    # Fingerprint tools — always accessible
    page: str | None = st.session_state.page
    if page in FINGERPRINT_PAGES:
        _render_fingerprint_page(page, session_id)
        return

    # Analysis tools — accessible without a main-flow target
    if page in ANALYSIS_TOOLS:
        if page == "Threat Correlation":
            threat_correlate.render(session_id)
        elif page == "CVE Exposure":
            cve_exposure.render(session_id)
        return

    # Act 3 modes — accessible without a main-flow target
    act3_mode: str | None = st.session_state.act3_mode
    if act3_mode in ACT3_MODES:
        _render_act3_page(act3_mode, session_id)
        return

    target: str = st.session_state.target
    is_ip: bool = st.session_state.is_ip
    step: int = st.session_state.step

    if not target:
        _no_target_placeholder(step)
        return

    # Back / Next navigation
    nav_cols = st.columns([1, 8, 1])
    with nav_cols[0]:
        min_step = STEP_INDICES["Port Scan"] if is_ip else 0
        if step > min_step and st.button("Back"):
            st.session_state.step -= 1
            st.rerun()
    with nav_cols[2]:
        if step < len(STEPS) - 1 and st.button("Next"):
            st.session_state.step += 1
            st.rerun()

    # Route to the active step
    if step == STEP_INDICES["CT Logs"]:
        records = ct.render(session_id, target)
        if records:
            st.session_state.ct_records = records

    elif step == STEP_INDICES["FDNS"]:
        ct_records = st.session_state.ct_records or []
        records = fdns.render(session_id, target, ct_records)
        if records:
            st.session_state.fdns_records = records

    elif step == STEP_INDICES["WHOIS"]:
        whois.render(session_id, target)

    elif step == STEP_INDICES["Port Scan"]:
        fdns_records = st.session_state.fdns_records or []
        ip_target = target if is_ip else st.session_state.get("scan_target_ip")
        records = scan.render(session_id, fdns_records, target=ip_target)
        if records:
            st.session_state.scan_records = records


if __name__ == "__main__":
    main()
