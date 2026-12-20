"""Bounded parser for Apache/Nginx Combined Log Format."""

import re
from io import BytesIO, TextIOWrapper
from urllib.parse import urlsplit

from core.ids import content_hash
from core.models import LogSourceType
from modules.soc.parsers.common import (
    MAX_FILE_BYTES,
    MAX_LINE_LENGTH,
    MAX_LOG_ROWS,
    EventImportResult,
    InvalidRowCollector,
    make_event,
)

_CLF_LINE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "'
    r'(?P<method>[A-Z]+) (?P<uri>\S+)(?: (?P<proto>[^"]*))?" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)(?: "(?P<ref>[^"]*)" '
    r'"(?P<ua>[^"]*)")?$'
)
MAX_REPEATED_TEXT_VALUES = 2048


def parse_clf_logs(
    raw: bytes,
    filename: str,
    *,
    project_id: str,
    asset_id: str,
    timezone_name: str,
) -> EventImportResult:
    """Parse Combined Log Format lines into UTC, asset-bound events."""
    if len(raw) > MAX_FILE_BYTES:
        return _result([], [f"Log file exceeds the {MAX_FILE_BYTES}-byte upload cap."], 0)
    source_id = content_hash(raw)
    events = []
    repeated_text: dict[str, str] = {}
    errors = []
    invalid_rows = InvalidRowCollector()
    total_lines = 0

    def reuse_text(value: str) -> str:
        existing = repeated_text.get(value)
        if existing is not None:
            return existing
        if len(repeated_text) < MAX_REPEATED_TEXT_VALUES:
            repeated_text[value] = value
        return value

    def record_invalid(line_number: int, reason: str, raw_line: str) -> None:
        invalid_rows.add(line_number, reason, raw_line)
        if len(errors) < 1000:
            errors.append(f"Line {line_number}: {reason}")

    try:
        with TextIOWrapper(BytesIO(raw), encoding="utf-8-sig", newline="") as lines:
            for line_number, source_line in enumerate(lines, start=1):
                total_lines = line_number
                if line_number > MAX_LOG_ROWS:
                    return _result(
                        [],
                        [f"Log import exceeds the {MAX_LOG_ROWS:,}-row per-import cap."],
                        line_number,
                    )
                line = source_line.rstrip("\r\n")
                if len(line) > MAX_LINE_LENGTH:
                    record_invalid(
                        line_number,
                        f"Line exceeds {MAX_LINE_LENGTH}-character safety limit",
                        line,
                    )
                    continue
                if "\x00" in line:
                    record_invalid(line_number, "Line contains a null byte", line)
                    continue
                matched = _CLF_LINE.fullmatch(line)
                if matched is None:
                    record_invalid(line_number, "Line is not valid Combined Log Format", line)
                    continue
                fields = matched.groupdict()
                try:
                    target = urlsplit(fields["uri"])
                    event = make_event(
                        {
                            "src_ip": fields["ip"],
                            "user": "" if fields["user"] == "-" else fields["user"],
                            "ts": fields["ts"],
                            "method": reuse_text(fields["method"]),
                            "uri": reuse_text(target.path or "/"),
                            "status": fields["status"],
                            "ua": reuse_text(fields["ua"] or ""),
                        },
                        mapping={
                            "src_ip": "src_ip",
                            "user": "user",
                            "ts": "ts",
                            "method": "method",
                            "uri": "uri",
                            "status": "status",
                            "ua": "ua",
                        },
                        raw_line=line,
                        source_id=source_id,
                        project_id=project_id,
                        asset_id=asset_id,
                        timezone_name=timezone_name,
                        source_type=LogSourceType.WEB_ACCESS,
                        action="http_request",
                        outcome="success" if int(fields["status"]) < 400 else "failure",
                        query=reuse_text(target.query) if target.query else None,
                        protocol=fields["proto"] or None,
                        response_size=(int(fields["size"]) if fields["size"] != "-" else None),
                        referrer=(fields["ref"] if fields["ref"] not in (None, "-") else None),
                    )
                except (ValueError, OverflowError) as exc:
                    record_invalid(line_number, str(exc), line)
                    continue
                events.append(event)
    except UnicodeDecodeError:
        return _result([], ["Combined log file is not valid UTF-8 text."], 0)

    events.sort(key=lambda event: event.ts)
    return _result(events, errors, total_lines, invalid_rows.report(total_lines, len(events)))


def _result(
    events: list,
    errors: list[str],
    total_lines: int,
    invalid_report=None,
) -> EventImportResult:
    status = "partial" if errors and events else "ok"
    if errors and not events:
        status = "rejected"
    return EventImportResult(
        events=events,
        errors=errors[:1000],
        counts={
            "total_lines": total_lines,
            "parsed": len(events),
            "skipped": max(0, total_lines - len(events)),
            "events": len(events),
            "invalid_rows": max(0, total_lines - len(events)),
        },
        invalid_report=invalid_report,
        status=status,
    )
