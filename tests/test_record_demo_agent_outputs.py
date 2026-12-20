import json
import sys

import pytest

from agents.recorded import RECORDED_LABEL, RecordedAgentBundle, load_recorded_demo
from core.redaction import Redactor
from integrations.llm import AIClient, FakeProvider, ProviderRateLimited, ProviderTimedOut
from tools.record_demo_agent_outputs import (
    RATE_LIMIT_MESSAGE,
    RecordingRateLimitError,
    _dry_run_responses,
    main,
    record_demo_outputs,
)


def _record(
    responses,
    path,
    *,
    api_key="",
    force=False,
    dry_run=False,
):
    provider = FakeProvider(responses)
    result = record_demo_outputs(
        client=AIClient(provider, Redactor()),
        model="main-test-model",
        model_fast="fast-test-model",
        output_path=path,
        app_commit="abc1234",
        api_key=api_key,
        force=force,
        dry_run=dry_run,
    )
    return result, provider


def _valid_responses():
    return list(_dry_run_responses())


def _assert_secret_absent(secret: str, text: str) -> None:
    if secret in text:
        raise AssertionError("A configured credential was exposed.")


def test_dry_run_uses_fake_provider_and_builds_metadata_without_writing(tmp_path):
    path = tmp_path / "recorded_agents.json"

    bundle, provider = _record(_valid_responses(), path, dry_run=True)

    assert isinstance(bundle, RecordedAgentBundle)
    assert not path.exists()
    assert len(provider.requests) == 3
    assert bundle.label == RECORDED_LABEL
    assert bundle.model_names.main == "main-test-model"
    assert bundle.model_names.fast == "fast-test-model"
    assert bundle.app_commit == "abc1234"
    assert bundle.token_totals.calls == 3
    assert bundle.token_totals.input_tokens > 0
    assert bundle.token_totals.output_tokens > 0
    assert bundle.recorded_at.utcoffset().total_seconds() == 0
    assert all(item.status == "accepted" for item in bundle.outputs)


def test_existing_recording_is_not_overwritten_without_force(tmp_path):
    path = tmp_path / "recorded_agents.json"
    path.write_text("existing sample", encoding="utf-8")
    provider = FakeProvider(_valid_responses())
    client = AIClient(provider, Redactor())

    with pytest.raises(FileExistsError, match="pass --force"):
        record_demo_outputs(
            client=client,
            model="main-test-model",
            output_path=path,
            app_commit="abc1234",
        )

    assert path.read_text(encoding="utf-8") == "existing sample"
    assert not provider.requests


def test_force_replaces_an_existing_recording(tmp_path):
    path = tmp_path / "recorded_agents.json"
    path.write_text("old sample", encoding="utf-8")

    _record(_valid_responses(), path, force=True)
    bundle = load_recorded_demo(path)

    assert bundle is not None
    assert bundle.app_commit == "abc1234"


def test_cli_dry_run_uses_fake_provider_without_writing(tmp_path, monkeypatch, capsys):
    path = tmp_path / "recorded_agents.json"
    monkeypatch.setattr(sys, "argv", ["record_demo_agent_outputs", "--dry-run", "--output",
                                     str(path)])

    main()

    assert not path.exists()
    assert "Dry run complete: 3 agent outputs; no file written." in capsys.readouterr().out


def test_first_429_stops_recording_without_retry_or_file(tmp_path):
    secret = "synthetic-secret-" + "for-rate-limit-test"
    path = tmp_path / "recorded_agents.json"
    provider = FakeProvider([ProviderRateLimited(secret), "unexpected extra response"])

    with pytest.raises(RecordingRateLimitError) as error:
        record_demo_outputs(
            client=AIClient(provider, Redactor()),
            model="main-test-model",
            output_path=path,
            app_commit="abc1234",
            api_key=secret,
        )

    _assert_secret_absent(secret, str(error.value))
    assert str(error.value) == RATE_LIMIT_MESSAGE
    assert not path.exists()
    assert len(provider.requests) == 1


def test_timeout_and_invalid_json_are_saved_as_rejected_outputs(tmp_path):
    secret = "synthetic-secret-" + "for-timeout-test"
    timeout_path = tmp_path / "timeout.json"
    responses = _valid_responses()
    responses[0] = ProviderTimedOut(secret)

    _record(responses, timeout_path, api_key=secret)
    timeout_bundle = load_recorded_demo(timeout_path)

    assert timeout_bundle is not None
    assert timeout_bundle.outputs[0].status == "rejected"
    assert timeout_bundle.outputs[0].rejection_reason == "timeout"
    assert timeout_bundle.outputs[0].output == {}
    _assert_secret_absent(secret, timeout_path.read_text(encoding="utf-8"))

    invalid_path = tmp_path / "invalid.json"
    responses = _valid_responses()
    responses = ["not json", "still not json", responses[1], responses[2]]
    _record(responses, invalid_path)
    invalid_bundle = load_recorded_demo(invalid_path)

    assert invalid_bundle is not None
    assert invalid_bundle.outputs[0].status == "rejected"
    assert invalid_bundle.outputs[0].rejection_reason == "invalid_json"


def test_unknown_evidence_is_saved_as_visible_rejected_candidate(tmp_path):
    responses = _valid_responses()
    valid_analyst = responses[0]

    def unknown_evidence(messages, schema):
        candidate = json.loads(valid_analyst(messages, schema))
        candidate["evidence_ids"] = ["EVD-UNKNOWN1"]
        return json.dumps(candidate)

    responses[0] = unknown_evidence
    path = tmp_path / "rejected.json"

    _record(responses, path)
    bundle = load_recorded_demo(path)

    assert bundle is not None
    rejected = bundle.outputs[0]
    assert rejected.status == "rejected"
    assert rejected.rejection_reason == "unknown_evidence_id"
    assert rejected.output["evidence_ids"] == ["EVD-UNKNOWN1"]


def test_configured_key_is_removed_from_recording_and_logs(tmp_path, caplog):
    secret = "synthetic-secret-" + "for-recorded-output"
    responses = _valid_responses()
    valid_analyst = responses[0]

    def response_with_secret(messages, schema):
        candidate = json.loads(valid_analyst(messages, schema))
        candidate["summary"] = secret
        return json.dumps(candidate)

    responses[0] = response_with_secret
    path = tmp_path / "safe-recording.json"

    _record(responses, path, api_key=secret)
    saved = path.read_text(encoding="utf-8")
    bundle = load_recorded_demo(path)

    assert bundle is not None
    assert bundle.outputs[0].status == "rejected"
    assert bundle.outputs[0].rejection_reason == "credential_redacted"
    _assert_secret_absent(secret, saved)
    _assert_secret_absent(secret, caplog.text)
