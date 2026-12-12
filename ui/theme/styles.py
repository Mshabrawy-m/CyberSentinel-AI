from pathlib import Path

import streamlit as st

_STYLESHEET = Path(__file__).with_name("styles.css")


def load_styles() -> None:
    css = _STYLESHEET.read_text(encoding="utf-8")
    st.html(f"<style>{css}</style>")
