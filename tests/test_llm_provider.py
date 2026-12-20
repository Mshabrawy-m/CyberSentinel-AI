"""Structured output, privacy, retry and budget checks without a Groq key."""

from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from groq import APIStatusError, APITimeoutError, RateLimitError
from pydantic import BaseModel, ConfigDict

from core.redaction import Redactor
from integrations.llm import (
    AIClient,
    EvidenceSummary,
    FakeProvider,
    GroqProvider,
    ProviderRateLimited,
    ProviderTimedOut,
    RunBudget,
)
from integrations.llm.config import AIConfiguration


class Answer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    summary: str
    evidence_ids: list[str]


def generate(client, evidence=None):
    return client.generate(
        model="configured-model", instruction="Review the evidence.", question="Review 192.0.2.1",
        evidence=evidence or [EvidenceSummary(id="EVD-12345678", title="Finding",
                                               summary="user=alice token=secret123")],
        output_type=Answer,
    )


def test_repair_is_once_redacted_and_validated_response_is_cached():
    provider = FakeProvider(["not json", '{"summary":"Review","evidence_ids":["EVD-12345678"]}'])
    client = AIClient(provider, Redactor())
    result = generate(client)
    assert result.status == "completed"
    assert result.output.evidence_ids == ["EVD-12345678"]
    assert client.budget.calls == 2
    assert generate(client).output == result.output
    assert client.budget.calls == 2
    sent = str(provider.requests)
    assert "192.0.2.1" not in sent and "alice" not in sent and "secret123" not in sent


def test_invalid_output_and_exhausted_budget_return_unavailable():
    provider = FakeProvider(["bad", "still bad", '{"summary":"x","evidence_ids":[]}'])
    client = AIClient(provider, Redactor())
    assert generate(client).status == "AI unavailable"
    assert client.budget.calls == 2
    limited = AIClient(FakeProvider(["bad", "bad"]), Redactor(), RunBudget(max_calls=1))
    assert generate(limited).status == "AI unavailable"
    assert limited.budget.calls == 1


def test_low_priority_evidence_is_dropped_as_whole_records():
    provider = FakeProvider(['{"summary":"ok","evidence_ids":[]}'])
    client = AIClient(provider, Redactor())
    items = [EvidenceSummary(id=f"EVD-{i:08x}", title="Finding", summary="word " * 190,
                             priority=i) for i in range(30)]
    result = generate(client, items)
    assert result.status == "completed" and result.input_tokens <= 4000
    assert 0 < len(result.evidence_ids) < len(items)
    assert result.evidence_ids[0] == items[-1].id


def test_groq_transport_honors_retry_after_and_falls_back_to_json():
    request = httpx.Request("POST", "https://example.test")
    limited = RateLimitError("limited", response=httpx.Response(
        429, headers={"retry-after": "2"}, request=request
    ), body=None)
    unsupported = APIStatusError("schema not supported", response=httpx.Response(
        400, request=request
    ), body=None)
    response = SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(
        content='{"summary":"ok","evidence_ids":[]}'
    ))])
    create = Mock(side_effect=[limited, unsupported, response])
    sdk = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    sleeps = []
    client = AIClient(GroqProvider("unused", client=sdk, sleep=sleeps.append), Redactor())
    assert generate(client).status == "completed"
    assert sleeps == [2]
    assert client.budget.calls == 3
    assert create.call_args.kwargs["response_format"] == {"type": "json_object"}
    assert create.call_args.kwargs["timeout"] <= 30


def test_groq_transport_can_fail_on_first_rate_limit_without_retrying():
    request = httpx.Request("POST", "https://example.test")
    limited = RateLimitError("limited", response=httpx.Response(
        429, headers={"retry-after": "2"}, request=request
    ), body=None)
    create = Mock(side_effect=[limited])
    sdk = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    client = GroqProvider(
        "unused", client=sdk, sleep=lambda _delay: None, max_rate_limit_retries=0
    )

    with pytest.raises(ProviderRateLimited):
        client.complete(
            model="test-model",
            messages=[{"role": "user", "content": "test"}],
            schema={"type": "object"},
            estimated_tokens=1,
            budget=RunBudget(max_calls=6),
        )

    assert create.call_count == 1


def test_groq_transport_maps_timeout_to_safe_failure_without_retry():
    create = Mock(side_effect=APITimeoutError("timeout"))
    sdk = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    client = GroqProvider("unused", client=sdk, max_rate_limit_retries=0)

    with pytest.raises(ProviderTimedOut) as error:
        client.complete(
            model="test-model",
            messages=[{"role": "user", "content": "test"}],
            schema={"type": "object"},
            estimated_tokens=1,
            budget=RunBudget(max_calls=1),
        )

    assert str(error.value) == "AI request timed out"
    assert create.call_count == 1


def test_configuration_hides_key_and_requires_secrets_for_models():
    config = AIConfiguration.from_secrets({"GROQ_MODEL_MAIN": "main"}, environment_key="secret")
    assert config.key_configured and not config.models_configured
    assert "secret" not in repr(config)
    environment_config = AIConfiguration.from_secrets(
        {}, environment_key="synthetic-key",
        environment_model_main="main-from-env",
        environment_model_fast="fast-from-env",
    )
    assert environment_config.models_configured
    assert environment_config.model_main == "main-from-env"
    assert environment_config.model_fast == "fast-from-env"
