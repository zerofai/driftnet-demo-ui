import streamlit as st


def fingerprint_card(
    record: dict,
    fp_field: str = "fingerprint",
    lookup: dict[str, dict] | None = None,
) -> None:
    ip = record.get("ip", "")
    port = record.get("port", "")
    fp = record.get(fp_field, "")
    date = record.get("date", "")
    entity = record.get("entity", "")
    asn = record.get("asn", "")
    geo_area = record.get("geo_area", "")
    geo_country = record.get("geo_country", "")

    match = lookup.get(fp) if (lookup and fp) else None

    with st.container(border=True):
        cols = st.columns([1, 3])
        with cols[0]:
            st.markdown(f"**{ip}:{port}**")
            if date:
                st.caption(f"Observed: {date}")
            if entity:
                st.caption(entity)
            if asn:
                st.caption(asn)
            if geo_area or geo_country:
                geo = geo_area or ""
                if geo_country and geo_country not in geo:
                    geo = f"{geo} ({geo_country})" if geo else geo_country
                st.caption(geo)
        with cols[1]:
            st.code(fp, language=None)
            if match:
                label = match.get("label", "")
                category = match.get("category", "")
                cat_lower = category.lower()
                display = f"**{label}** — {category}" if category else f"**{label}**"
                if "c2" in cat_lower or "implant" in cat_lower:
                    st.error(f"Known match: {display}")
                elif "legitimate" in cat_lower or "cdn" in cat_lower:
                    st.success(f"Known match: {display}")
                else:
                    st.info(f"Known match: {display}")
            elif fp:
                st.caption("No local match")


def fingerprint_list(
    records: list[dict],
    fp_field: str = "fingerprint",
    lookup: dict[str, dict] | None = None,
) -> None:
    if not records:
        st.info("No fingerprints found.")
        return
    for r in records:
        fingerprint_card(r, fp_field, lookup=lookup)
