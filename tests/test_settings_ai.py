from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from integrations.llm import FakeProvider
from integrations.llm.config import AIConfiguration


def test_settings_requires_consent_and_never_displays_key():
    app = AppTest.from_file("../app.py").run(timeout=10)
    secret = "synthetic-private-" + "test-key"
    app.secrets["GROQ_API_KEY"] = secret
    app.secrets["GROQ_MODEL_MAIN"] = "main-model"
    app.secrets["GROQ_MODEL_FAST"] = "fast-model"
    app.switch_page("ui/pages/settings.py").run(timeout=10)
    checkbox = app.checkbox(key="settings-ai-consent")
    assert not checkbox.value
    assert app.button(key="settings-ai-connection").disabled
    assert any(item.value == "Groq key configured: yes" for item in app.caption)
    _assert_secret_absent(secret, str([item.value for item in app.caption]))
    with patch(
        "integrations.llm.connection.GroqProvider",
        side_effect=lambda _key, **_kwargs: FakeProvider(['{"healthy":true}']),
    ) as provider_factory:
        checkbox.check().run(timeout=10)
        assert not app.button(key="settings-ai-connection").disabled
        app.button(key="settings-ai-connection").click().run(timeout=10)
    assert provider_factory.call_count == 1
    assert not app.exception
    result_text = str([item.value for item in [*app.success, *app.error]])
    assert "PASS" in result_text
    assert "latency_ms=" in result_text
    assert "input_tokens=" in result_text and "output_tokens=" in result_text
    _assert_secret_absent(secret, result_text)
    _assert_secret_absent(secret, str(app.session_state.to_dict()))
    app.switch_page("ui/pages/overview.py").run(timeout=10)
    assert any(
        "AI is on. Redacted evidence summaries may be sent to Groq." in item.value
        for item in app.markdown
    )
    app.switch_page("ui/pages/settings.py").run(timeout=10)
    app.checkbox(key="settings-ai-consent").uncheck().run(timeout=10)
    assert not app.exception


def test_settings_connection_button_is_disabled_without_a_key():
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.secrets["GROQ_MODEL_MAIN"] = "main-model"
    app.secrets["GROQ_MODEL_FAST"] = "fast-model"
    with patch(
        "core.repositories.session.ai_configuration",
        return_value=AIConfiguration.from_secrets({}),
    ):
        app.switch_page("ui/pages/settings.py").run(timeout=10)
    assert app.button(key="settings-ai-connection").disabled
    assert not app.exception


def _assert_secret_absent(secret: str, text: str) -> None:
    if secret in text:
        raise AssertionError("A configured credential was exposed.")
