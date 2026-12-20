"""Strict, read-only loading for human-recorded demo agent responses."""

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from core.models.common import ensure_utc, utc_now

ROOT = Path(__file__).parents[1]
RECORDED_DEMO_PATH = ROOT / "data" / "demo" / "recorded_agents.json"
MAX_RECORDED_BYTES = 1_048_576
RECORDED_LABEL = "RECORDED SAMPLE — not live AI"


class RecordedAgentOutput(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    agent_type: Literal["analyst", "investigator", "reporter"]
    target_id: str = Field(min_length=1, max_length=80)
    evidence_ids: list[str] = Field(default_factory=list, max_length=100)
    output: dict[str, Any] = Field(default_factory=dict)
    status: Literal["accepted", "rejected"] = "accepted"
    rejection_reason: str | None = Field(default=None, max_length=120)

    @model_validator(mode="after")
    def status_has_consistent_evidence(self) -> "RecordedAgentOutput":
        if self.status == "accepted":
            if not self.evidence_ids or self.rejection_reason is not None:
                raise ValueError("Accepted recordings require evidence and no rejection reason.")
        elif not self.rejection_reason:
            raise ValueError("Rejected recordings require a reason.")
        return self


class RecordedModelNames(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    main: str = Field(min_length=1, max_length=120)
    fast: str = Field(min_length=1, max_length=120)


class RecordedTokenTotals(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    calls: int = Field(ge=0)
    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)


class RecordedAgentBundle(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    label: Literal[RECORDED_LABEL] = RECORDED_LABEL
    dataset: str = Field(min_length=1, max_length=200)
    recorded_at: datetime
    model_names: RecordedModelNames = Field(
        default_factory=lambda: RecordedModelNames(main="not recorded", fast="not recorded")
    )
    app_commit: str = Field(default="unknown", min_length=1, max_length=64)
    token_totals: RecordedTokenTotals = Field(
        default_factory=lambda: RecordedTokenTotals(calls=0, input_tokens=0, output_tokens=0)
    )
    outputs: list[RecordedAgentOutput] = Field(min_length=3, max_length=3)

    @field_validator("recorded_at")
    @classmethod
    def recorded_at_is_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)

    @field_validator("outputs")
    @classmethod
    def each_agent_is_recorded_once(
        cls, value: list[RecordedAgentOutput]
    ) -> list[RecordedAgentOutput]:
        agents = [item.agent_type for item in value]
        if set(agents) != {"analyst", "investigator", "reporter"} or len(set(agents)) != 3:
            raise ValueError("A recorded demo must contain exactly one output per agent.")
        return value


def load_recorded_demo(path: Path = RECORDED_DEMO_PATH) -> RecordedAgentBundle | None:
    """Return no sample when absent; reject oversized, malformed, or invalid recordings."""
    if not path.exists():
        return None
    if path.stat().st_size > MAX_RECORDED_BYTES:
        raise ValueError("Recorded demo output exceeds the 1 MiB size limit.")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        return RecordedAgentBundle.model_validate(payload)
    except (OSError, UnicodeError, json.JSONDecodeError, ValidationError) as exc:
        raise ValueError("Recorded demo output is invalid.") from exc


def build_recorded_bundle(
    *,
    dataset: str,
    outputs: list[RecordedAgentOutput],
    model_names: RecordedModelNames | None = None,
    app_commit: str = "unknown",
    token_totals: RecordedTokenTotals | None = None,
) -> RecordedAgentBundle:
    """Validate a complete recorded sample before it is written to disk."""
    return RecordedAgentBundle(
        dataset=dataset,
        recorded_at=utc_now(),
        model_names=model_names or RecordedModelNames(main="not recorded", fast="not recorded"),
        app_commit=app_commit,
        token_totals=token_totals or RecordedTokenTotals(
            calls=0, input_tokens=0, output_tokens=0
        ),
        outputs=outputs,
    )
