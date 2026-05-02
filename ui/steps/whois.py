import os

import httpx
import streamlit as st

from ui.components.tables import result_table

_API = os.environ.get("API_BASE_URL", "http://localhost:8000")


def render(session_id: str, domain: str) -> list[dict]:
    st.header("Step 3: WHOIS")
    st.caption("Retrieve domain registration, registrar, ownership, and expiry data.")
    st.write(f"Looking up registration info for **{domain}**.")

    with st.expander("How this works", expanded=False):
        st.markdown(
            """
**What it does:** Retrieves domain registration metadata — who registered it, when, through which
registrar, and when it expires. WHOIS is foundational context for any domain investigation: it
establishes ownership, age, and whether the domain is at risk of expiry or takeover.

**Technology:** Driftnet's `domain/whois` endpoint aggregates WHOIS data across global registrars.
Coverage varies by TLD: gTLDs (`.com`, `.net`, `.org`) typically return full records; many ccTLDs
have redacted or limited WHOIS due to local data protection rules. GDPR privacy services further
redact registrant contact details for EU-registered domains.

**Expected outcome:** Registration and expiry dates, registrar name, nameserver configuration, and
registrant org/email where available. **Domain age is a key risk signal** — domains registered within
the last 30 days are disproportionately associated with phishing, malware distribution, and brand
impersonation campaigns.

**Next steps:** Note whether the expiry date is imminent (expired or expiring soon = potential domain
takeover risk). Cross-reference registrant email or org against other known infrastructure. Compare the
WHOIS nameservers against what FDNS returned — discrepancies may indicate partial hijacking or DNS
misconfiguration.
            """
        )

    run = st.button("Run WHOIS Lookup", key="whois_run")
    if run or st.session_state.get("whois_records") is None:
        with st.spinner("Querying WHOIS..."):
            try:
                resp = httpx.get(
                    f"{_API}/whois",
                    params={"domain": domain, "session_id": session_id},
                    timeout=60,
                )
                resp.raise_for_status()
                st.session_state.whois_records = resp.json()
            except httpx.HTTPError as exc:
                st.error(f"API error: {exc}")
                st.session_state.whois_records = []

    records: list[dict] = st.session_state.get("whois_records", [])
    result_table(records, title="WHOIS results")
    return records
