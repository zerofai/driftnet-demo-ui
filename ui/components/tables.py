import pandas as pd
import streamlit as st


def result_table(
    records: list[dict],
    title: str = "",
    highlight_col: str = "",
    key: str = "",
) -> None:
    if title:
        st.subheader(title)
    if not records:
        st.info("No results found.")
        return

    df = pd.DataFrame(records)

    if highlight_col and highlight_col in df.columns:

        def _highlight_honeypot(row):
            if row.get(highlight_col):
                return ["background-color: #ff4b4b22"] * len(row)
            return [""] * len(row)

        st.dataframe(
            df.style.apply(_highlight_honeypot, axis=1),
            use_container_width=True,
        )
    else:
        st.dataframe(df, use_container_width=True)
