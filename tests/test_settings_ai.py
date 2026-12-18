from streamlit.testing.v1 import AppTest


def test_settings_requires_consent_and_never_displays_key():
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.secrets["GROQ_API_KEY"] = "private-test-key"
    app.secrets["GROQ_MODEL_MAIN"] = "main-model"
    app.secrets["GROQ_MODEL_FAST"] = "fast-model"
    app.switch_page("ui/pages/settings.py").run(timeout=10)
    checkbox = app.checkbox(key="settings-ai-consent")
    assert not checkbox.value
    assert any(item.value == "Groq key configured: yes" for item in app.caption)
    assert "private-test-key" not in str([item.value for item in app.caption])
    checkbox.check().run(timeout=10)
    assert not app.exception
    app.switch_page("ui/pages/overview.py").run(timeout=10)
    assert any(item.value.startswith("AI is on.") for item in app.caption)
    app.switch_page("ui/pages/settings.py").run(timeout=10)
    app.checkbox(key="settings-ai-consent").uncheck().run(timeout=10)
    assert not app.exception
