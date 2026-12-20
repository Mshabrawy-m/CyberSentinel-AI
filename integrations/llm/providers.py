"""Transport providers with explicit call budgets and bounded retries."""

import math
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, Protocol

from groq import (
    APIConnectionError,
    APIStatusError,
    APITimeoutError,
    Groq,
    GroqError,
    RateLimitError,
)


class ProviderUnavailable(Exception):
    """A safe, non-sensitive failure returned to the application layer."""


class ProviderRateLimited(ProviderUnavailable):
    """The provider rejected a request because its rate limit was reached."""


class ProviderTimedOut(ProviderUnavailable):
    """The provider request exceeded its timeout."""


@dataclass(frozen=True)
class ProviderTokenUsage:
    prompt_tokens: int | None
    completion_tokens: int | None
    estimated: bool = False


FakeResponse = str | Exception | Callable[[list[dict[str, str]], dict[str, Any]], str]


@dataclass
class RunBudget:
    max_calls: int = 6
    calls: int = 0
    input_tokens: int = 0
    deadline: float = field(default_factory=lambda: time.monotonic() + 55, repr=False)

    def __post_init__(self) -> None:
        if not 1 <= self.max_calls <= 6:
            raise ValueError("A run permits between 1 and 6 model calls.")

    def consume(self, estimated_tokens: int) -> None:
        if self.calls >= self.max_calls or time.monotonic() >= self.deadline:
            raise ProviderUnavailable("AI unavailable")
        self.calls += 1
        self.input_tokens += estimated_tokens

    def remaining_seconds(self) -> float:
        return max(0, self.deadline - time.monotonic())


class Provider(Protocol):
    def complete(
        self, *, model: str, messages: list[dict[str, str]], schema: dict[str, Any],
        estimated_tokens: int, budget: RunBudget,
    ) -> str: ...


class FakeProvider:
    """Return scripted text without network access."""

    def __init__(self, responses: list[FakeResponse]) -> None:
        self.responses = iter(responses)
        self.requests: list[list[dict[str, str]]] = []
        self.last_usage: ProviderTokenUsage | None = None

    def complete(
        self, *, model: str, messages: list[dict[str, str]], schema: dict[str, Any],
        estimated_tokens: int, budget: RunBudget,
    ) -> str:
        budget.consume(estimated_tokens)
        self.requests.append(messages)
        self.last_usage = None
        try:
            response = next(self.responses)
        except StopIteration as exc:
            raise ProviderUnavailable("AI unavailable") from exc
        if isinstance(response, Exception):
            raise response
        if callable(response):
            response = response(messages, schema)
        self.last_usage = ProviderTokenUsage(
            prompt_tokens=estimated_tokens,
            completion_tokens=(len(response) + 3) // 4,
            estimated=True,
        )
        return response


class GroqProvider:
    """Use Groq's SDK with bounded retries and no implicit SDK retries."""

    def __init__(
        self,
        api_key: str,
        *,
        client: Any | None = None,
        sleep=time.sleep,
        max_rate_limit_retries: int | None = None,
        allow_json_mode_fallback: bool = True,
    ) -> None:
        if max_rate_limit_retries is not None and max_rate_limit_retries < 0:
            raise ValueError("Rate-limit retries cannot be negative.")
        self._client = client or Groq(api_key=api_key, timeout=30, max_retries=0)
        self._sleep = sleep
        self._max_rate_limit_retries = max_rate_limit_retries
        self._allow_json_mode_fallback = allow_json_mode_fallback
        self.last_usage: ProviderTokenUsage | None = None

    def complete(
        self, *, model: str, messages: list[dict[str, str]], schema: dict[str, Any],
        estimated_tokens: int, budget: RunBudget,
    ) -> str:
        mode: dict[str, Any] = {
            "type": "json_schema", "json_schema": {
                "name": "agent_response", "strict": False, "schema": schema,
            },
        }
        retry = 0
        self.last_usage = None
        while True:
            budget.consume(estimated_tokens)
            try:
                response = self._client.chat.completions.create(
                    model=model, messages=messages, response_format=mode,
                    timeout=min(30, budget.remaining_seconds()),
                )
                content = response.choices[0].message.content
                if not content:
                    raise ProviderUnavailable("AI unavailable")
                usage = getattr(response, "usage", None)
                self.last_usage = ProviderTokenUsage(
                    prompt_tokens=_token_count(getattr(usage, "prompt_tokens", None)),
                    completion_tokens=_token_count(
                        getattr(usage, "completion_tokens", None)
                    ),
                )
                return content
            except RateLimitError as exc:
                if (
                    self._max_rate_limit_retries is not None
                    and retry >= self._max_rate_limit_retries
                ):
                    raise ProviderRateLimited("AI rate limit reached") from exc
                delay = _retry_delay(exc.response.headers.get("retry-after"), retry)
                retry += 1
                if budget.calls >= budget.max_calls or delay >= budget.remaining_seconds():
                    raise ProviderRateLimited("AI rate limit reached") from exc
                self._sleep(delay)
            except APIStatusError as exc:
                message = str(exc).casefold()
                unsupported = exc.status_code == 400 and any(
                    text in message for text in ("not supported", "unsupported", "not available")
                )
                if (
                    unsupported
                    and mode["type"] == "json_schema"
                    and self._allow_json_mode_fallback
                ):
                    mode = {"type": "json_object"}
                    continue
                raise ProviderUnavailable("AI unavailable") from exc
            except APITimeoutError as exc:
                raise ProviderTimedOut("AI request timed out") from exc
            except (APIConnectionError, GroqError, IndexError, AttributeError) as exc:
                raise ProviderUnavailable("AI unavailable") from exc


def _token_count(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def _retry_delay(retry_after: str | None, attempt: int) -> float:
    fallback = min(2 ** attempt, 16)
    if not retry_after:
        return float(fallback)
    try:
        seconds = float(retry_after)
        return max(seconds, 0) if math.isfinite(seconds) else float(fallback)
    except ValueError:
        try:
            timestamp = parsedate_to_datetime(retry_after)
            return max((timestamp - datetime.now(UTC)).total_seconds(), 0)
        except (ValueError, TypeError, OverflowError):
            return float(fallback)
