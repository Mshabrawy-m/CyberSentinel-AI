"""One-call structured-output connection checks shared by the UI and CLI."""

import time
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, ValidationError
from pydantic.types import StrictBool

from integrations.llm.config import AIConfiguration
from integrations.llm.providers import (
    GroqProvider,
    Provider,
    ProviderRateLimited,
    ProviderTimedOut,
    ProviderTokenUsage,
    ProviderUnavailable,
    RunBudget,
)


class ConnectionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    healthy: StrictBool


@dataclass(frozen=True)
class ConnectionCheck:
    model: str
    latency_ms: float
    token_usage: ProviderTokenUsage | None
    structured_output_validated: bool
    passed: bool
    failure_reason: str | None = None


def run_connection_check(provider: Provider, model: str) -> ConnectionCheck:
    """Send one fixed, non-sensitive prompt and validate its structured response."""
    started = time.perf_counter()
    messages = [
        {
            "role": "system",
            "content": "Return only JSON matching the requested schema.",
        },
        {
            "role": "user",
            "content": 'Return {"healthy": true}.',
        },
    ]
    estimated_tokens = (sum(len(item["content"]) for item in messages) + 3) // 4
    try:
        raw = provider.complete(
            model=model,
            messages=messages,
            schema=ConnectionResponse.model_json_schema(),
            estimated_tokens=estimated_tokens,
            budget=RunBudget(max_calls=1),
        )
    except ProviderRateLimited:
        return _failure(provider, model, started, "rate_limited")
    except ProviderTimedOut:
        return _failure(provider, model, started, "timeout")
    except ProviderUnavailable:
        return _failure(provider, model, started, "unavailable")

    usage = getattr(provider, "last_usage", None)
    try:
        response = ConnectionResponse.model_validate_json(raw)
    except ValidationError:
        return ConnectionCheck(
            model=model,
            latency_ms=_elapsed_ms(started),
            token_usage=usage,
            structured_output_validated=False,
            passed=False,
            failure_reason="invalid_structured_output",
        )
    return ConnectionCheck(
        model=model,
        latency_ms=_elapsed_ms(started),
        token_usage=usage,
        structured_output_validated=True,
        passed=response.healthy,
        failure_reason=None if response.healthy else "unhealthy_response",
    )


def check_groq_connection(
    configuration: AIConfiguration, *, model: str
) -> ConnectionCheck:
    """Use a single Groq request; do not retry rate limits or schema fallback."""
    if not configuration.key_configured:
        return _not_configured(model, "key_not_configured")
    if not model.strip():
        return _not_configured(model, "model_not_configured")
    provider = GroqProvider(
        configuration.api_key.get_secret_value(),
        max_rate_limit_retries=0,
        allow_json_mode_fallback=False,
    )
    return run_connection_check(provider, model)


def format_connection_check(
    result: ConnectionCheck, *, configured_secret: str = ""
) -> str:
    """Format only the model, timing, token counts, validation result, and status."""
    model = " ".join(result.model.split())[:120] or "<not-configured>"
    if configured_secret:
        model = model.replace(configured_secret, "[redacted]")
    usage = result.token_usage
    if usage is None:
        input_tokens, output_tokens = "n/a", "n/a"
    else:
        input_tokens = _format_token_count(usage.prompt_tokens)
        output_tokens = _format_token_count(usage.completion_tokens)
    validation = "yes" if result.structured_output_validated else "no"
    status = "PASS" if result.passed else "FAIL"
    return (
        f"model={model} latency_ms={result.latency_ms:.1f} "
        f"input_tokens={input_tokens} output_tokens={output_tokens} "
        f"structured_output_validated={validation} {status}"
    )


def _failure(
    provider: Provider, model: str, started: float, reason: str
) -> ConnectionCheck:
    return ConnectionCheck(
        model=model,
        latency_ms=_elapsed_ms(started),
        token_usage=getattr(provider, "last_usage", None),
        structured_output_validated=False,
        passed=False,
        failure_reason=reason,
    )


def _not_configured(model: str, reason: str) -> ConnectionCheck:
    return ConnectionCheck(
        model=model,
        latency_ms=0,
        token_usage=None,
        structured_output_validated=False,
        passed=False,
        failure_reason=reason,
    )


def _elapsed_ms(started: float) -> float:
    return (time.perf_counter() - started) * 1000


def _format_token_count(value: int | None) -> str:
    return "n/a" if value is None else str(value)
