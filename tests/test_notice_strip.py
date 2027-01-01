"""Tests for the single workspace notice strip."""

from streamlit.testing.v1 import AppTest


def _render(passcode_configured: bool, ai_on: bool) -> None:
    import streamlit as st

    from ui.components.page_parts import render_notice_strip

    st.session_state["app.passcode_configured"] = passcode_configured
    st.session_state["ai.consent"] = ai_on
    render_notice_strip()


def test_notice_strip_contains_required_text_without_passcode():
    at = AppTest.from_function(_render, args=(False, False), default_timeout=30).run()
    assert not at.exception
    text = " ".join(m.value for m in at.markdown)
    assert "Passcode gate is off." in text
    assert "Data is not saved on the server. Export your project bundle." in text
    assert "Use synthetic or sanitized data only." in text
    assert "AI is on." not in text
    assert text.count("cs-notice-strip") == 1


def test_notice_strip_omits_passcode_notice_when_configured():
    at = AppTest.from_function(_render, args=(True, False), default_timeout=30).run()
    assert not at.exception
    text = " ".join(m.value for m in at.markdown)
    assert "Passcode gate is off." not in text
    assert "Data is not saved on the server. Export your project bundle." in text
    assert "Use synthetic or sanitized data only." in text


def test_notice_strip_includes_ai_notice_when_enabled():
    at = AppTest.from_function(_render, args=(True, True), default_timeout=30).run()
    assert not at.exception
    text = " ".join(m.value for m in at.markdown)
    assert "AI is on. Redacted evidence summaries may be sent to Groq." in text
