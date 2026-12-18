"""Shared bounded parsing result and event normalization helpers."""

import csv
import io
import re
from collections import Counter
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field

from core.ids import content_hash, event_dedup_key, id_from_hash
from core.models import LogSourceType, SecurityEvent
from modules.audit.export import safe_csv_cell

MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_LOG_ROWS = 100_000
MAX_LINE_LENGTH = 8192
MAX_FIELD_LENGTH = 4096
MAX_ERRORS = 1000
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class InvalidRowExample(BaseModel):
    line_number: int
    reason: str
    example: str


class InvalidRowReport(BaseModel):
    total_lines: int
    parsed: int
    skipped: int
    reasons: dict[str, int]
    examples: list[InvalidRowExample]
    csv_content: str


class InvalidRowCollector:
    """Accumulate reason counts, a bounded preview, and a two-column CSV."""

    def __init__(self) -> None:
        self._reasons: Counter[str] = Counter()
        self._examples: list[InvalidRowExample] = []
        self._csv = io.StringIO(newline="")
        self._writer = csv.writer(self._csv)
        self._writer.writerow(["line_number", "reason"])
        self._skipped = 0

    def add(self, line_number: int, reason: str, raw: str) -> None:
        safe_reason = clean_text(reason)[:200] or "Invalid row"
        self._reasons[safe_reason] += 1
        self._skipped += 1
        self._writer.writerow([line_number, safe_csv_cell(safe_reason)])
        if len(self._examples) < 50:
            self._examples.append(
                InvalidRowExample(
                    line_number=line_number,
                    reason=safe_reason,
                    example=clean_text(raw)[:200],
                )
            )

    def report(self, total_lines: int, parsed: int) -> InvalidRowReport:
        return InvalidRowReport(
            total_lines=total_lines,
            parsed=parsed,
            skipped=self._skipped,
            reasons=dict(self._reasons),
            examples=list(self._examples),
            csv_content=self._csv.getvalue(),
        )


class EventImportResult(BaseModel):
    """Bounded parse output with skipped-row diagnostics for preview."""

    model_config = ConfigDict(extra="forbid", strict=True)

    events: list[SecurityEvent] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    counts: dict[str, int] = Field(default_factory=dict)
    invalid_report: InvalidRowReport | None = None
    status: str


def invalid_report_csv(report: InvalidRowReport) -> bytes:
    """Export only invalid source line numbers and their reason."""
    return report.csv_content.encode("utf-8")


def clean_text(value: Any) -> str:
    if value is None:
        return ""
    return _CONTROL_CHARACTERS.sub(" ", str(value))[:MAX_FIELD_LENGTH].strip()


def normalize_timestamp(value: str, timezone_name: str) -> tuple[datetime, datetime, bool]:
    """Return UTC time, original time, and whether a timezone was assumed."""
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        try:
            parsed = datetime.strptime(value.strip(), "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            raise ValueError("timestamp is not valid ISO-8601 or Apache CLF") from exc
    if parsed.tzinfo is not None and parsed.utcoffset() is not None:
        return parsed.astimezone(UTC), parsed, False
    try:
        zone = ZoneInfo(timezone_name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError("project timezone is not a recognized IANA timezone") from exc
    first = parsed.replace(tzinfo=zone, fold=0)
    second = parsed.replace(tzinfo=zone, fold=1)
    if first.utcoffset() != second.utcoffset():
        # Ambiguous fall-back time is resolved consistently to the first occurrence.
        if first.astimezone(UTC).astimezone(zone).replace(tzinfo=None) != parsed:
            raise ValueError("timestamp falls in a nonexistent local time during a DST change")
    return first.astimezone(UTC), parsed, True


def make_event(
    record: dict[str, Any],
    *,
    mapping: dict[str, str],
    raw_line: str,
    source_id: str,
    project_id: str,
    asset_id: str,
    timezone_name: str,
    year_assumed: bool = False,
    timestamp_override: datetime | None = None,
    auth_user: str | None = None,
    src_port: int | None = None,
    dest_port: int | None = None,
    action: str | None = None,
    outcome: str | None = None,
    query: str | None = None,
    protocol: str | None = None,
    response_size: int | None = None,
    referrer: str | None = None,
    source_type: LogSourceType | None = None,
) -> SecurityEvent:
    values = {
        target: clean_text(record.get(source_column)) for target, source_column in mapping.items()
    }
    if timestamp_override is None:
        timestamp_value = values.get("ts", "")
        if not timestamp_value:
            raise ValueError("timestamp field is empty")
        ts, original_ts, tz_assumed = normalize_timestamp(timestamp_value, timezone_name)
    else:
        ts, original_ts, tz_assumed = normalize_timestamp(
            timestamp_override.isoformat(), timezone_name
        )

    src_ip = _optional_ip(values.get("src_ip", ""), "source IP")
    dest_ip = _optional_ip(values.get("dest_ip", ""), "destination IP")
    parsed_dest_port = (
        _optional_int(values.get("dest_port", ""), "destination port", low=1, high=65535)
        if dest_port is None
        else dest_port
    )
    status = _optional_int(values.get("status", ""), "status", low=100, high=599)
    method = values.get("method") or None
    uri = values.get("uri") or None
    line_hash = content_hash(raw_line)
    dedup_key = event_dedup_key(
        ts, str(src_ip or ""), method or "", uri or "", status or "", line_hash
    )
    return SecurityEvent(
        id=id_from_hash("EVT", dedup_key),
        project_id=project_id,
        asset_id=asset_id,
        ts=ts,
        original_ts=original_ts,
        tz_assumed=tz_assumed,
        year_assumed=year_assumed,
        src_ip=src_ip,
        dest_ip=dest_ip,
        user=auth_user if auth_user is not None else (values.get("user") or None),
        method=method,
        uri=uri,
        query=query,
        protocol=protocol,
        status=status,
        response_size=response_size,
        referrer=referrer,
        src_port=src_port,
        dest_port=parsed_dest_port,
        ua=values.get("ua") or None,
        action=action if action is not None else (values.get("action") or None),
        outcome=outcome if outcome is not None else (values.get("outcome") or None),
        source_id=source_id,
        source_type=source_type,
        dedup_key=dedup_key,
    )


def _optional_ip(value: str, label: str):
    if not value:
        return None
    try:
        return ip_address(value)
    except ValueError as exc:
        raise ValueError(f"{label} is invalid") from exc


def _optional_int(value: str, label: str, *, low: int, high: int) -> int | None:
    if not value:
        return None
    try:
        parsed = int(value)
    except ValueError as exc:
        raise ValueError(f"{label} is not an integer") from exc
    if not low <= parsed <= high:
        raise ValueError(f"{label} must be between {low} and {high}")
    return parsed
