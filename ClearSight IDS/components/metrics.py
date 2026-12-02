import streamlit as st


def render_metric_card(title: str, value, delta=None, help_text: str | None = None) -> None:
    st.metric(
        label=title,
        value=value,
        delta=delta,
        help=help_text,
        border=True,
    )