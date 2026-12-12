import streamlit as st


def render_page(title: str, purpose: str, empty_state: str) -> None:
    st.title(title)
    st.caption(purpose)
    st.info(empty_state, icon=":material/info:")
