"""Streamlit presentation for the optional session passcode gate."""

import time

import streamlit as st

from core.repositories.session import session_value, set_session_value
from core.security.auth import record_attempt

_FAILURES_KEY = "security.passcode.failures"
_LOCKED_UNTIL_KEY = "security.passcode.locked_until"
_UNLOCKED_KEY = "security.passcode.unlocked"


def render_passcode_gate(expected: str) -> bool:
    """Render a passcode form and return whether protected app content may render."""
    if session_value(_UNLOCKED_KEY, False):
        return True
    locked_until = float(session_value(_LOCKED_UNTIL_KEY, 0.0))
    now = time.time()
    if now < locked_until:
        st.title("Access temporarily locked")
        st.caption(f"Try again in {max(1, int(locked_until - now))} seconds.")
        return False

    st.title("Passcode required")
    with st.form("passcode-gate"):
        candidate = st.text_input("App passcode", type="password")
        submitted = st.form_submit_button("Unlock")
    if not submitted:
        return False

    result = record_attempt(
        candidate,
        expected,
        failures=int(session_value(_FAILURES_KEY, 0)),
        locked_until=locked_until,
        now=now,
    )
    set_session_value(_FAILURES_KEY, result.failures)
    set_session_value(_LOCKED_UNTIL_KEY, result.locked_until)
    if result.accepted:
        set_session_value(_UNLOCKED_KEY, True)
        st.rerun()
    if result.locked_until > now:
        st.error("Too many incorrect attempts. Access is temporarily locked.")
    else:
        st.error(f"Passcode is incorrect. Attempts remaining: {result.attempts_remaining}.")
    return False
