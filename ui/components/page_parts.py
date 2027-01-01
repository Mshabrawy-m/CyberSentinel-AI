"""Reusable page structure and provenance presentation."""

import re
from collections.abc import Callable
from html import escape

import streamlit as st

from core.models import CorrelationState
from core.repositories.session import ai_enabled
from ui.theme.tokens import CORRELATION_STATE_COLORS

_CSS_KEY = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def _notice_strip_text() -> str:
    parts = []
    if not st.session_state.get("app.passcode_configured", False):
        parts.append("Passcode gate is off.")
    parts.append("Data is not saved on the server. Export your project bundle.")
    parts.append("Use synthetic or sanitized data only.")
    if ai_enabled():
        parts.append("AI is on. Redacted evidence summaries may be sent to Groq.")
    return "  ".join(parts)


def render_notice_strip() -> None:
    """Render the single quiet workspace notice strip."""
    st.markdown(
        f'<div class="cs-notice-strip">{escape(_notice_strip_text())}</div>',
        unsafe_allow_html=True,
    )


def page_header(
    title: str,
    purpose: str,
    *,
    action_label: str | None = None,
    on_action: Callable[[], None] | None = None,
    key: str = "page",
) -> None:
    """Render a left-aligned title and purpose with a reserved action slot."""
    if not _CSS_KEY.fullmatch(key):
        raise ValueError("key must contain lowercase letters, digits, and hyphens")
    title_column, action_column = st.columns([5, 1], vertical_alignment="top")
    with title_column:
        st.title(title)
        st.markdown(
            f'<p class="cs-page-subtitle">{escape(purpose)}</p>',
            unsafe_allow_html=True,
        )
        render_notice_strip()
    with action_column:
        if action_label is None:
            st.empty()
        else:
            st.button(
                action_label,
                key=f"{key}-primary-action",
                on_click=on_action,
                disabled=on_action is None,
                type="primary",
            )


def empty_state(message: str) -> None:
    """Render one concise next-step message in a quiet bordered region."""
    with st.container(border=True):
        st.caption(message)


def correlation_chip(state: CorrelationState) -> None:
    """Render a state label using the design guide's evidence colors."""
    color = CORRELATION_STATE_COLORS[state]
    label = state.value.replace("_", " ").capitalize()
    st.markdown(
        f'<span style="border-left:4px solid {color};background:{color}22;'
        f'color:#1E2127;padding:3px 8px;border-radius:4px">{label}</span>',
        unsafe_allow_html=True,
    )


def provenance_label(
    detail: str,
    *,
    ai_generated: bool,
    key: str,
) -> None:
    """Label output provenance, using a dashed rail for AI-generated content."""
    if not _CSS_KEY.fullmatch(key):
        raise ValueError("key must contain lowercase letters, digits, and hyphens")
    if ai_generated:
        label = f"AI-generated A� {detail}"
        container_key = f"provenance-ai-{key}"
    else:
        label = f"Deterministic A� {detail}"
        container_key = f"provenance-deterministic-{key}"
    with st.container(key=container_key):
        if ai_generated:
            st.markdown(
                f'<div style="border-left:2px dashed #6B7684;padding:4px 10px">'
                f"{escape(label)}</div>",
                unsafe_allow_html=True,
            )
        else:
            st.caption(label)
