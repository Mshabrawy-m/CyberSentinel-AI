import json

import pytest

from agents.recorded import (
    RecordedAgentOutput,
    build_recorded_bundle,
    load_recorded_demo,
)


def fixture_outputs():
    return [
        RecordedAgentOutput(
            agent_type=agent_type,
            target_id=f"TEST-{index}",
            evidence_ids=[f"EVD-TEST{index:04d}"],
            output={"summary": f"Test fixture output {index}."},
        )
        for index, agent_type in enumerate(("analyst", "investigator", "reporter"), start=1)
    ]


def test_missing_recording_returns_empty_demo_state(tmp_path):
    assert load_recorded_demo(tmp_path / "test_fixture_recorded_agents.json") is None


def test_test_fixture_recording_loads_and_requires_all_agent_types(tmp_path):
    path = tmp_path / "test_fixture_recorded_agents.json"
    bundle = build_recorded_bundle(dataset="Test-only fixture", outputs=fixture_outputs())
    path.write_text(json.dumps(bundle.model_dump(mode="json")), encoding="utf-8")
    loaded = load_recorded_demo(path)
    assert loaded is not None
    assert loaded.dataset == "Test-only fixture"
    assert {output.agent_type for output in loaded.outputs} == {
        "analyst", "investigator", "reporter",
    }

    with pytest.raises(ValueError, match="invalid"):
        path.write_text('{"dataset":"broken"}', encoding="utf-8")
        load_recorded_demo(path)
