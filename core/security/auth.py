"""Passcode comparison and per-session attempt policy."""

import hmac
from dataclasses import dataclass

MAX_ATTEMPTS = 5
COOLDOWN_SECONDS = 60


@dataclass(frozen=True)
class AttemptResult:
    """Outcome of one passcode attempt without retaining the supplied value."""

    accepted: bool
    failures: int
    locked_until: float
    attempts_remaining: int


def compare_passcode(candidate: str, expected: str) -> bool:
    """Compare secrets in constant time without logging or echoing either value."""
    return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))


def record_attempt(
    candidate: str,
    expected: str,
    *,
    failures: int,
    locked_until: float,
    now: float,
    max_attempts: int = MAX_ATTEMPTS,
    cooldown_seconds: int = COOLDOWN_SECONDS,
) -> AttemptResult:
    """Apply a bounded attempt policy and return only non-secret state."""
    if now < locked_until:
        return AttemptResult(False, failures, locked_until, 0)
    if compare_passcode(candidate, expected):
        return AttemptResult(True, 0, 0.0, max_attempts)
    next_failures = failures + 1
    if next_failures >= max_attempts:
        return AttemptResult(False, 0, now + cooldown_seconds, 0)
    return AttemptResult(False, next_failures, 0.0, max_attempts - next_failures)
