"""Safe CSV, JSON-array, object, and NDJSON event parsing with field mapping."""

import csv
import json
from typing import Any, Literal

from core.ids import content_hash
from core.models import LogSourceType
from modules.soc.parsers.common import (
    MAX_ERRORS,
    MAX_FILE_BYTES,
    MAX_LINE_LENGTH,
    MAX_LOG_ROWS,
    EventImportResult,
    InvalidRowCollector,
    make_event,
)

LogFormat = Literal["csv", "json", "ndjson"]
_FIELDS = {
    "ts", "src_ip", "dest_ip", "dest_port", "user", "method", "uri", "status", "ua",
    "action", "outcome",
}


def log_columns(raw: bytes, format: LogFormat) -> list[str]:
    """Read bounded tabular column names for the mapping step."""
    _, columns = _load_records(raw, format)
    return columns


def parse_tabular_logs(
    raw: bytes,
    filename: str,
    *,
    project_id: str,
    asset_id: str,
    format: LogFormat,
    mapping: dict[str, str],
    timezone_name: str,
    source_type: LogSourceType | None = None,
) -> EventImportResult:
    """Normalize mapped records to UTC SecurityEvents and report invalid rows."""
    try:
        records, columns = _load_records(raw, format)
    except ValueError as exc:
        return _result([], [str(exc)], 0)
    if not mapping.get("ts"):
        return _result([], ["Map a timestamp column before parsing."], len(records))
    if mapping.keys() - _FIELDS:
        return _result([], ["Field mapping contains an unsupported event field."], len(records))
    if any(column not in columns for column in mapping.values()):
        return _result(
            [], ["Saved field mapping refers to columns missing from this file."], len(records)
        )

    source_id = content_hash(raw)
    events = []
    errors = []
    invalid_rows = InvalidRowCollector()
    for record, raw_line, row_number in records:
        try:
            event = make_event(
                record,
                mapping=mapping,
                raw_line=raw_line,
                source_id=source_id,
                project_id=project_id,
                asset_id=asset_id,
                timezone_name=timezone_name,
                source_type=source_type,
            )
        except (ValueError, TypeError) as exc:
            reason = str(exc)
            invalid_rows.add(row_number, reason, raw_line)
            if len(errors) < MAX_ERRORS:
                errors.append(f"Row {row_number}: {reason}")
            continue
        events.append(event)
    events.sort(key=lambda event: event.ts)
    total_lines = len(raw.decode("utf-8-sig").splitlines())
    return _result(
        events,
        errors,
        total_lines,
        columns=len(columns),
        invalid_report=invalid_rows.report(total_lines, len(events)),
    )


def _load_records(
    raw: bytes, format: LogFormat
) -> tuple[list[tuple[dict[str, Any], str, int]], list[str]]:
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError(f"Log file exceeds the {MAX_FILE_BYTES}-byte upload cap.")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("Log file is not valid UTF-8 text.") from exc
    if any(len(line) > MAX_LINE_LENGTH for line in text.splitlines()):
        raise ValueError(f"A log line exceeds the {MAX_LINE_LENGTH}-character safety limit.")

    if format == "csv":
        return _csv_records(text)
    if format == "ndjson":
        return _ndjson_records(text)
    return _json_records(text)


def _csv_records(text: str) -> tuple[list[tuple[dict[str, Any], str, int]], list[str]]:
    lines = text.splitlines()
    if not lines:
        raise ValueError("CSV log requires a header row.")
    try:
        headers = next(csv.reader([lines[0]]))
    except csv.Error as exc:
        raise ValueError("CSV header is malformed.") from exc
    headers = [header.strip() for header in headers]
    if not headers or any(not header for header in headers):
        raise ValueError("CSV log requires non-empty column headers.")
    if len(headers) != len(set(headers)):
        raise ValueError("CSV log contains duplicate column headers.")
    records = []
    for line_number, line in enumerate(lines[1:], start=2):
        if not line.strip():
            continue
        if len(records) >= MAX_LOG_ROWS:
            raise ValueError(f"Log import exceeds the {MAX_LOG_ROWS:,}-row per-import cap.")
        try:
            row = next(csv.reader([line], strict=True))
        except (csv.Error, StopIteration) as exc:
            raise ValueError(f"CSV row {line_number} is malformed.") from exc
        if len(row) != len(headers):
            raise ValueError(f"CSV row {line_number} does not match the header column count.")
        records.append((dict(zip(headers, row, strict=True)), line, line_number))
    return records, headers


def _ndjson_records(text: str) -> tuple[list[tuple[dict[str, Any], str, int]], list[str]]:
    records = []
    columns = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        if len(records) >= MAX_LOG_ROWS:
            raise ValueError(f"Log import exceeds the {MAX_LOG_ROWS:,}-row per-import cap.")
        try:
            record = json.loads(line, object_pairs_hook=_unique_object)
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise ValueError(
                f"NDJSON line {line_number} is malformed or has duplicate keys."
            ) from exc
        if not isinstance(record, dict):
            raise ValueError(f"NDJSON line {line_number} must contain a JSON object.")
        records.append((record, line, line_number))
        _collect_columns(record, columns)
    return records, columns


def _json_records(text: str) -> tuple[list[tuple[dict[str, Any], str, int]], list[str]]:
    try:
        payload = json.loads(text, object_pairs_hook=_unique_object)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError("JSON log is malformed or contains duplicate object keys.") from exc
    if _node_count(payload) > MAX_LOG_ROWS * 20:
        raise ValueError("JSON log exceeds the parser element safety limit.")
    if isinstance(payload, dict):
        rows = payload.get("events", payload.get("records", payload.get("logs")))
        if rows is None:
            rows = [payload]
    else:
        rows = payload
    if not isinstance(rows, list):
        raise ValueError("JSON log must contain an array of event objects.")
    if len(rows) > MAX_LOG_ROWS:
        raise ValueError(f"Log import exceeds the {MAX_LOG_ROWS:,}-row per-import cap.")
    if any(not isinstance(record, dict) for record in rows):
        raise ValueError("JSON log rows must all be objects.")
    columns: list[str] = []
    records = []
    for line_number, record in enumerate(rows, start=1):
        _collect_columns(record, columns)
        canonical_record = json.dumps(
            record, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
        records.append((record, canonical_record, line_number))
    return records, columns


def _collect_columns(record: dict[str, Any], columns: list[str]) -> None:
    for key in record:
        if not isinstance(key, str):
            raise ValueError("JSON log column names must be strings.")
        if key not in columns:
            columns.append(key)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _node_count(payload: Any) -> int:
    pending = [payload]
    count = 0
    while pending:
        current = pending.pop()
        count += 1
        if isinstance(current, dict):
            pending.extend(current.keys())
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)
        if count > MAX_LOG_ROWS * 20:
            return count
    return count


def _result(
    events: list,
    errors: list[str],
    records_seen: int,
    *,
    columns: int = 0,
    invalid_report=None,
) -> EventImportResult:
    skipped = (
        invalid_report.skipped
        if invalid_report is not None
        else max(0, records_seen - len(events))
    )
    status = "partial" if errors and events else "ok"
    if errors and not events:
        status = "rejected"
    return EventImportResult(
        events=events,
        errors=errors,
        counts={
            "records_seen": records_seen,
            "events": len(events),
            "invalid_rows": skipped,
            "total_lines": records_seen,
            "parsed": len(events),
            "skipped": skipped,
            "columns": columns,
        },
        invalid_report=invalid_report,
        status=status,
    )
