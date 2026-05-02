import streamlit as st


def ip_selector(
    records: list[dict],
    label: str = "Select IP to pivot to:",
    key: str = "pivot_ip",
) -> str | None:
    # FDNSRecord has ips: list[str]; PortRecord has ip: str
    ips: set[str] = set()
    for r in records:
        if isinstance(r.get("ips"), list):
            ips.update(r["ips"])
        elif r.get("ip"):
            ips.add(r["ip"])
    if not ips:
        st.warning("No IPs available to pivot to.")
        return None
    return st.selectbox(label, sorted(ips), key=key)


def subdomain_selector(
    records: list[dict],
    field: str = "subdomain",
    label: str = "Select subdomain to pivot to:",
    key: str = "pivot_subdomain",
) -> str | None:
    values = sorted({r[field] for r in records if r.get(field)})
    if not values:
        st.warning("No subdomains available to pivot to.")
        return None
    return st.selectbox(label, values, key=key)


def port_ip_selector(
    records: list[dict],
    label: str = "Select IP to fingerprint:",
    key: str = "pivot_port_ip",
) -> str | None:
    ips = sorted({r["ip"] for r in records if r.get("ip")})
    if not ips:
        st.warning("No IPs available from port scan.")
        return None
    return st.selectbox(label, ips, key=key)
