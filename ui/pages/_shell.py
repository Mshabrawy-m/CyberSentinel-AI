import streamlit as st


def render_page(title: str, purpose: str, empty_state: str) -> None:
    header, primary_action_slot = st.columns([5, 1], vertical_alignment="top")
    with header:
        st.title(title)
        st.caption(purpose)
    with primary_action_slot:
        st.empty()

    with st.container(border=True):
        st.caption(empty_state)
