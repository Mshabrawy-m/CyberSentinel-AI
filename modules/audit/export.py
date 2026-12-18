"""CSV export helpers that neutralize spreadsheet formula cells."""

import csv
import io
import json

from core.models import AuditLog

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def safe_csv_cell(value: object) -> str:
    """Prefix text that could be interpreted as a spreadsheet formula."""
    text = str(value)
    return f"'{text}" if text.startswith(_FORMULA_PREFIXES) else text


def audit_csv(entries: list[AuditLog]) -> bytes:
    """Serialize audit records as UTF-8 CSV with formula-safe cells."""
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, lineterminator="\r\n")
    writer.writerow(
        ("timestamp_utc", "actor", "action", "entity_id", "integrity_status", "details_json")
    )
    for entry in sorted(entries, key=lambda item: (item.timestamp, item.id)):
        values = (
            entry.timestamp.isoformat().replace("+00:00", "Z"),
            entry.actor,
            entry.action,
            entry.entity_id or "",
            entry.integrity_status,
            json.dumps(entry.details, ensure_ascii=False, sort_keys=True),
        )
        writer.writerow([safe_csv_cell(value) for value in values])
    return stream.getvalue().encode("utf-8")
