"""Bounded parser for common Linux OpenSSH auth.log messages."""

import re
from datetime import datetime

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

_SYSLOG_LINE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<clock>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"sshd\[(?P<pid>\d+)\]:\s+(?P<message>.*)$"
)
_FAILED = re.compile(
    r"^Failed password for (?:(?P<invalid>invalid user) )?(?P<user>\S+) from "
    r"(?P<ip>[0-9A-Fa-f:.]+) port (?P<port>\d+)\b"
)
_INVALID = re.compile(
    r"^Invalid user (?P<user>\S+) from (?P<ip>[0-9A-Fa-f:.]+) port (?P<port>\d+)\b"
)
_ACCEPTED = re.compile(
    r"^Accepted (?P<method>password|publickey) for (?P<user>\S+) from "
    r"(?P<ip>[0-9A-Fa-f:.]+) port (?P<port>\d+)\b"
)
_MONTHS = {
    name: number
    for number, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
        start=1,
    )
}


def parse_auth_log(
    raw: bytes,
    filename: str,
    *,
    project_id: str,
    asset_id: str,
    year: int,
    timezone_name: str,
) -> EventImportResult:
    """Parse supported sshd auth events, requiring a user-supplied year."""
    if not 1970 <= year <= 9998:
        return _result([], ["Chosen syslog year must be between 1970 and 9998."], 0)
    if len(raw) > MAX_FILE_BYTES:
        return _result([], [f"Log file exceeds the {MAX_FILE_BYTES}-byte upload cap."], 0)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return _result([], ["auth.log is not valid UTF-8 text."], 0)
    lines = text.splitlines()
    if len(lines) > MAX_LOG_ROWS:
        return _result([], [f"Log import exceeds the {MAX_LOG_ROWS:,}-row per-import cap."], 0)

    source_id = content_hash(raw)
    current_year = year
    previous_month: int | None = None
    events = []
    errors = []
    invalid_rows = InvalidRowCollector()
    records_seen = 0
    for line_number, line in enumerate(lines, start=1):
        records_seen += 1
        if len(line) > MAX_LINE_LENGTH:
            message = f"Line {line_number} exceeds the {MAX_LINE_LENGTH}-character safety limit."
        else:
            parsed = _SYSLOG_LINE.match(line)
            if parsed is None:
                message = f"Line {line_number} is not a supported sshd auth.log record."
            else:
                month = _MONTHS.get(parsed.group("month"))
                if month is None:
                    message = f"Line {line_number} has an unknown syslog month."
                else:
                    if previous_month == 12 and month == 1:
                        current_year += 1
                    previous_month = month
                    message_text = parsed.group("message")
                    event_match = _FAILED.match(message_text)
                    action = "ssh_authentication"
                    outcome = "failed_password"
                    if event_match is not None and event_match.group("invalid"):
                        outcome = "failed_invalid_user_password"
                    if event_match is None:
                        event_match = _INVALID.match(message_text)
                        outcome = "invalid_user"
                    if event_match is None:
                        event_match = _ACCEPTED.match(message_text)
                        if event_match is not None:
                            outcome = f"accepted_{event_match.group('method')}"
                    if event_match is None:
                        message = (
                            f"Line {line_number} has an unsupported sshd authentication message."
                        )
                    else:
                        try:
                            timestamp = datetime.strptime(
                                f"{current_year} {parsed.group('month')} "
                                f"{parsed.group('day')} {parsed.group('clock')}",
                                "%Y %b %d %H:%M:%S",
                            )
                            event = make_event(
                                {"src_ip": event_match.group("ip")},
                                mapping={"src_ip": "src_ip"},
                                raw_line=line,
                                source_id=source_id,
                                project_id=project_id,
                                asset_id=asset_id,
                                timezone_name=timezone_name,
                                source_type=LogSourceType.AUTH,
                                year_assumed=True,
                                timestamp_override=timestamp,
                                auth_user=event_match.group("user"),
                                src_port=int(event_match.group("port")),
                                action=action,
                                outcome=outcome,
                            )
                            events.append(event)
                            message = ""
                        except (ValueError, OverflowError) as exc:
                            message = f"Line {line_number}: {exc}"
        if message:
            reason = re.sub(r"^(?:Line|Row) \d+:?\s*", "", message)
            invalid_rows.add(line_number, reason, line)
            if len(errors) < MAX_ERRORS:
                errors.append(message)
    events.sort(key=lambda event: event.ts)
    return _result(
        events,
        errors,
        len(lines),
        invalid_report=invalid_rows.report(len(lines), len(events)),
    )


def _result(
    events: list, errors: list[str], records_seen: int, invalid_report=None
) -> EventImportResult:
    status = "partial" if events and errors else "ok"
    if errors and not events:
        status = "rejected"
    return EventImportResult(
        events=events,
        errors=errors,
        counts={
            "records_seen": records_seen,
            "events": len(events),
            "invalid_rows": max(0, records_seen - len(events)),
            "total_lines": records_seen,
            "parsed": len(events),
            "skipped": invalid_report.skipped if invalid_report is not None else 0,
        },
        invalid_report=invalid_report,
        status=status,
    )
