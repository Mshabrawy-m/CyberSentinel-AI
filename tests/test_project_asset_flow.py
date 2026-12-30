"""AppTest coverage for the project-to-asset setup flow."""

from streamlit.testing.v1 import AppTest


def test_create_project_then_add_and_list_asset():
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    app.text_input[0].set_value("Flow project")
    app.text_input[1].set_value("UTC")
    app.number_input[0].set_value(7)
    app.form_submit_button[0].click().run(timeout=10)
    assert not app.exception

    app.switch_page("ui/pages/assets.py").run(timeout=10)
    app.text_input[0].set_value("Flow web")
    app.selectbox(key="asset-type").select("web application")
    app.text_area[0].set_value("192.0.2.30")
    app.text_area[1].set_value("flow.example.test")
    app.text_input[1].set_value("https://flow.example.test")
    app.checkbox[0].check()
    app.text_input[2].set_value("Approved test scope")
    app.form_submit_button[0].click().run(timeout=10)

    assert not app.exception
    assert any("Flow web" in str(frame.value) for frame in app.dataframe)
