"""Bounded parser for Apache/Nginx Combined Log Format."""

import re
from urllib.parse import urlsplit

from core.ids import content_hash
from modules.soc.parsers.common import (
    MAX_FILE_BYTES,
    MAX_LINE_LENGTH,
    MAX_LOG_ROWS,
    EventImportResult,
    make_event,
)

_CLF_LINE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "'
    r'(?P<method>[A-Z]+) (?P<uri>\S+)(?: (?P<proto>[^"]*))?" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)(?: "(?P<ref>[^"]*)" '
    r'"(?P<ua>[^"]*)")?$'
)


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
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return _result([], ["Combined log file is not valid UTF-8 text."], 0)

    lines = text.splitlines()
    if len(lines) > MAX_LOG_ROWS:
        return _result(
            [], [f"Log import exceeds the {MAX_LOG_ROWS:,}-row per-import cap."], len(lines)
        )
    source_id = content_hash(raw)
    ordered_events = []
    errors = []
    for line_number, line in enumerate(lines, start=1):
        if len(line) > MAX_LINE_LENGTH:
            errors.append(
                f"Line {line_number} exceeds the {MAX_LINE_LENGTH}-character safety limit."
            )
            continue
        if "\x00" in line:
            errors.append(f"Line {line_number} contains a null byte.")
            continue
        matched = _CLF_LINE.fullmatch(line)
        if matched is None:
            errors.append(f"Line {line_number} is not valid Combined Log Format.")
            continue
        fields = matched.groupdict()
        try:
            request_target = fields["uri"]
            target = urlsplit(request_target)
            path = target.path or "/"
            event = make_event(
                {
                    "src_ip": fields["ip"],
                    "user": "" if fields["user"] == "-" else fields["user"],
                    "ts": fields["ts"],
                    "method": fields["method"],
                    "uri": path,
                    "status": fields["status"],
                    "ua": fields["ua"] or "",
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
                query=target.query or None,
                protocol=fields["proto"] or None,
                response_size=(int(fields["size"]) if fields["size"] != "-" else None),
                referrer=(fields["ref"] if fields["ref"] not in (None, "-") else None),
            )
        except (ValueError, OverflowError) as exc:
            errors.append(f"Line {line_number}: {exc}")
            continue
        ordered_events.append((event.ts, line_number, event))

    events = [event for _, _, event in sorted(ordered_events, key=lambda item: (item[0], item[1]))]
    return _result(events, errors, len(lines))


def _result(events: list, errors: list[str], total_lines: int) -> EventImportResult:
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
        status=status,
    )
