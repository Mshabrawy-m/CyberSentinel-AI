import json

from streamlit.testing.v1 import AppTest

from agents.recorded import RecordedAgentOutput, build_recorded_bundle


def fixture_outputs():
    return [
        RecordedAgentOutput(
            agent_type=agent_type,
            target_id=f"TEST-{index}",
            evidence_ids=[f"EVD-{index:08x}"],
            output={"summary": f"Test fixture output {index}."},
        )
        for index, agent_type in enumerate(("analyst", "investigator", "reporter"), start=1)
    ]


def test_recorded_demo_ui_is_empty_until_fixture_exists(tmp_path):
    path = tmp_path / "test_fixture_recorded_agents.json"
    app = AppTest.from_string(
        "import streamlit as st\n"
        "from pathlib import Path\n"
        "from ui.components.recorded_agents import render_recorded_agent_samples\n"
        "render_recorded_agent_samples(Path(st.session_state['fixture_path']))\n"
    )
    app.session_state["fixture_path"] = str(path)
    app.run()
    assert not app.exception
    assert any("No recorded sample yet" in item.value for item in app.caption)
    assert not any("RECORDED SAMPLE" in item.value for item in app.caption)

    bundle = build_recorded_bundle(dataset="Test-only fixture", outputs=fixture_outputs())
    path.write_text(json.dumps(bundle.model_dump(mode="json")), encoding="utf-8")
    app.run()
    assert not app.exception
    assert any(item.value == "RECORDED SAMPLE — not live AI" for item in app.caption)
    assert any("Test-only fixture" in item.value for item in app.caption)
