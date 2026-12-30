"""Human-readable form validation messages and AppTest coverage."""

from typing import Annotated

import pytest
from pydantic import BaseModel, Field, HttpUrl, StringConstraints, ValidationError, field_validator
from streamlit.testing.v1 import AppTest

from core.models import Asset, Criticality
from core.models.common import StrictIP
from ui.validation import validation_message


class _Sample(BaseModel):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
    criticality: Criticality
    analysis_window_days: int
    base_url: HttpUrl | None = None
    ips: list[StrictIP] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def check_name(cls, value: str) -> str:
        if value == "forbidden":
            raise ValueError("Name is not allowed in this project")
        return value


def _message_for(model: type[BaseModel], payload: dict[str, object]) -> str:
    with pytest.raises(ValidationError) as error:
        model.model_validate(payload)
    return validation_message(error.value)


@pytest.mark.parametrize(
    ("model", "payload", "expected"),
    [
        (_Sample, {}, "Name is required. Criticality is required. Analysis window is required."),
        (_Sample, {"name": "", "criticality": "low", "analysis_window_days": 7},
         "Name is required."),
        (_Sample, {"name": "x" * 81, "criticality": "low", "analysis_window_days": 7},
         "Name must be at most 80 characters."),
        (_Sample, {"name": "Demo", "criticality": "unknown", "analysis_window_days": 7},
         "Criticality must be one of the allowed values."),
        (_Sample, {"name": "Demo", "criticality": "low", "analysis_window_days": "many"},
         "Analysis window must be a whole number."),
        (_Sample, {"name": "Demo", "criticality": "low", "analysis_window_days": 7,
                   "base_url": "not a url"}, "Base URL must be a valid URL."),
        (_Sample, {"name": "Demo", "criticality": "low", "analysis_window_days": 7,
                   "ips": ["1.2.3"]}, "IP address '1.2.3' is not valid."),
        (_Sample, {"name": "forbidden", "criticality": "low", "analysis_window_days": 7},
         "Name is not allowed in this project"),
    ],
)
def test_validation_message_maps_each_error_type(
    model: type[BaseModel], payload: dict[str, object], expected: str
) -> None:
    assert _message_for(model, payload) == expected


def test_validation_message_never_leaks_pydantic_details() -> None:
    with pytest.raises(ValidationError) as error:
        Asset.model_validate(
            {"id": "a", "project_id": "p", "name": "n", "type": "", "ips": ["1.2.3"]}
        )
    message = validation_message(error.value)
    assert "Asset type is required." in message
    assert "IP address '1.2.3' is not valid." in message
    forbidden = ("pydantic", "validation error", "input_value", "errors.pydantic.dev", "Asset(")
    for marker in forbidden:
        assert marker.lower() not in message.lower()


def test_validation_message_accepts_custom_labels() -> None:
    with pytest.raises(ValidationError) as error:
        Asset.model_validate({"id": "a", "project_id": "p", "name": "n", "type": ""})
    assert "Asset category is required." in validation_message(
        error.value, labels={"type": "Asset category"}
    )


def test_validation_message_fallback_for_uncaught_type() -> None:
    class _Weird(BaseModel):
        model_config = {"extra": "forbid"}

        value: int

    assert _message_for(_Weird, {"value": 1, "extra": 2}) == "Extra is invalid."


def test_validation_message_sanitizes_raw_exception() -> None:
    raw = (
        "1 validation error for Asset\ninput_value=''\n"
        "For further information visit https://errors.pydantic.dev"
    )
    assert validation_message(ValueError(raw)) == "The submitted values are invalid."
    assert validation_message(ValueError("Select a scan date.")) == "Select a scan date."


def _all_ui_text(app: AppTest) -> str:
    parts = [str(item.value) for item in [*app.error, *app.success, *app.warning, *app.info]]
    parts.extend(str(item.value) for item in app.markdown)
    return "\n".join(parts).lower()


def test_assets_empty_type_shows_readable_error_without_pydantic_text() -> None:
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    app.text_input[0].set_value("Validation project")
    app.form_submit_button[0].click().run(timeout=10)
    assert not app.exception

    app.switch_page("ui/pages/assets.py").run(timeout=10)
    assert app.selectbox(key="asset-type").value == ""
    app.text_input[0].set_value("Unclassified asset")
    app.form_submit_button[0].click().run(timeout=10)

    assert not app.exception
    assert any("Asset type is required." in item.value for item in app.error)
    text = _all_ui_text(app)
    assert "pydantic" not in text
    assert "validation error" not in text


def test_projects_empty_name_shows_readable_error_without_pydantic_text() -> None:
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    app.text_input[0].set_value("")
    app.form_submit_button[0].click().run(timeout=10)

    assert not app.exception
    assert any("Name is required." in item.value for item in app.error)
    text = _all_ui_text(app)
    assert "pydantic" not in text
    assert "validation error" not in text


def test_next_step_guidance_after_project_and_asset_creation() -> None:
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    app.text_input[0].set_value("Guidance project")
    app.form_submit_button[0].click().run(timeout=10)
    assert not app.exception
    assert any(
        item.value == "Project created. Next: add an asset under Assess > Assets."
        for item in app.success
    )

    app.switch_page("ui/pages/assets.py").run(timeout=10)
    app.text_input[0].set_value("Guidance asset")
    app.selectbox(key="asset-type").select("server")
    app.form_submit_button[0].click().run(timeout=10)
    assert not app.exception
    assert any(
        item.value == "Asset added. Next: import a report under Assess > Pentest Import."
        for item in app.success
    )


def test_demo_button_visible_on_overview_empty_state_and_projects_all_states() -> None:
    app = AppTest.from_file("../app.py").run(timeout=10)
    assert any(item.label == "Load demo dataset" for item in app.button)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    assert any(item.label == "Load demo dataset" for item in app.button)
    app.text_input[0].set_value("Demo visibility project")
    app.form_submit_button[0].click().run(timeout=10)
    assert not app.exception
    assert any(item.label == "Load demo dataset" for item in app.button)
