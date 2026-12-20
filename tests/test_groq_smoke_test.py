from integrations.llm import (
    FakeProvider,
    ProviderRateLimited,
    ProviderTimedOut,
    run_connection_check,
)
from integrations.llm.config import AIConfiguration
from tools import groq_smoke_test

_VALID_RESPONSE = '{"healthy":true}'


def _assert_secret_absent(secret: str, text: str) -> None:
    if secret in text:
        raise AssertionError("A configured credential was exposed.")


def test_connection_check_uses_one_request_and_validates_structured_output():
    provider = FakeProvider([_VALID_RESPONSE])

    result = run_connection_check(provider, "test-model")

    assert result.passed
    assert result.structured_output_validated
    assert result.token_usage is not None and result.token_usage.estimated
    assert len(provider.requests) == 1


def test_connection_check_reports_invalid_json_without_retrying():
    provider = FakeProvider(["not-json"])

    result = run_connection_check(provider, "test-model")

    assert not result.passed
    assert not result.structured_output_validated
    assert result.failure_reason == "invalid_structured_output"
    assert len(provider.requests) == 1


def test_connection_check_safely_reports_rate_limit_and_timeout(caplog):
    secret = "synthetic-secret-" + "for-test-only"
    for failure, expected in (
        (ProviderRateLimited(secret), "rate_limited"),
        (ProviderTimedOut(secret), "timeout"),
    ):
        provider = FakeProvider([failure])
        result = run_connection_check(provider, "test-model")
        _assert_secret_absent(secret, str(result))
        _assert_secret_absent(secret, caplog.text)
        assert result.failure_reason == expected
        assert len(provider.requests) == 1


def test_cli_checks_both_models_once_and_prints_only_safe_summary(monkeypatch, capsys):
    secret = "synthetic-secret-" + "cli-test"
    configuration = AIConfiguration.from_secrets({
        "GROQ_MODEL_MAIN": "main-model",
        "GROQ_MODEL_FAST": "fast-model",
    }, environment_key=secret)
    providers = iter([
        FakeProvider([_VALID_RESPONSE]),
        FakeProvider([_VALID_RESPONSE]),
    ])
    calls = []

    def fake_check(_configuration, *, model):
        calls.append(model)
        return run_connection_check(next(providers), model)

    monkeypatch.setattr(groq_smoke_test, "_configuration", lambda: configuration)
    monkeypatch.setattr(groq_smoke_test, "check_groq_connection", fake_check)

    exit_code = groq_smoke_test.main()
    output = capsys.readouterr().out

    assert exit_code == 0
    assert calls == ["main-model", "fast-model"]
    assert len(output.splitlines()) == 2
    assert all("PASS" in line for line in output.splitlines())
    assert all("structured_output_validated=yes" in line for line in output.splitlines())
    assert all("input_tokens=" in line and "output_tokens=" in line for line in output.splitlines())
    _assert_secret_absent(secret, output)
