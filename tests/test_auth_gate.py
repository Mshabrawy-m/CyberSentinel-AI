"""Passcode gate policy and Streamlit locked-flow coverage."""

from streamlit.testing.v1 import AppTest

from core.security.auth import compare_passcode, record_attempt


def test_passcode_comparison_and_attempt_policy():
    assert compare_passcode("safe-code", "safe-code")
    assert not compare_passcode("wrong-code", "safe-code")
    result = record_attempt(
        "wrong",
        "safe-code",
        failures=4,
        locked_until=0,
        now=100,
    )
    assert not result.accepted
    assert result.failures == 0
    assert result.locked_until == 100 + 60
    assert result.attempts_remaining == 0


def gate_test_app() -> None:
    import streamlit as st

    from ui.auth_gate import render_passcode_gate

    if render_passcode_gate("test-passcode"):
        st.title("Protected workspace")


def test_app_test_locked_wrong_correct_and_lockout_states():
    app = AppTest.from_function(gate_test_app).run(timeout=10)
    assert not app.exception
    assert [element.value for element in app.title] == ["Passcode required"]

    app.text_input[0].set_value("wrong-secret")
    app.form_submit_button[0].click().run(timeout=10)
    assert not app.exception
    assert "wrong-secret" not in " ".join(element.value for element in app.error)
    assert "Attempts remaining: 4" in app.error[0].value

    app.text_input[0].set_value("test-passcode")
    app.form_submit_button[0].click().run(timeout=10)
    assert not app.exception
    assert [element.value for element in app.title] == ["Protected workspace"]

    locked_app = AppTest.from_function(gate_test_app)
    locked_app.session_state["security.passcode.failures"] = 4
    locked_app.run(timeout=10)
    locked_app.text_input[0].set_value("wrong-secret")
    locked_app.form_submit_button[0].click().run(timeout=10)
    assert not locked_app.exception
    assert "temporarily locked" in locked_app.error[0].value
    locked_app.run(timeout=10)
    assert [element.value for element in locked_app.title] == ["Access temporarily locked"]
