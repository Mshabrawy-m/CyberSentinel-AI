"""Human-readable validation messages for form errors."""

from __future__ import annotations

from pydantic import ValidationError

_FIELD_LABELS: dict[str, str] = {
    "name": "Name",
    "description": "Description",
    "timezone": "Timezone",
    "analysis_window_days": "Analysis window",
    "type": "Asset type",
    "ips": "IP addresses",
    "hostnames": "Hostnames",
    "base_url": "Base URL",
    "criticality": "Criticality",
    "in_scope": "In scope",
    "authorization_note": "Authorization note",
    "tester_ips": "Tester IPs",
    "title": "Title",
    "actor": "Analyst name",
    "note": "Note",
    "reason": "Reason",
    "body": "Note",
    "file_name": "File name",
}

_TYPE_MESSAGES = {
    "string_too_long": "{label} must be at most {max_length} characters.",
    "enum": "{label} must be one of the allowed values.",
    "literal_error": "{label} must be one of the allowed values.",
    "int_parsing": "{label} must be a whole number.",
    "float_parsing": "{label} must be a number.",
    "bool_parsing": "{label} must be true or false.",
    "url_parsing": "{label} must be a valid URL.",
    "url_scheme": "{label} must start with http:// or https://.",
    "uuid_parsing": "{label} is invalid.",
}

_UNSAFE_MARKERS = (
    "pydantic",
    "validation error",
    "input_value",
    "errors.pydantic.dev",
    "for further information",
    "traceback",
)


def _label(loc: tuple[object, ...], labels: dict[str, str]) -> str:
    for part in reversed(loc):
        if isinstance(part, str):
            return labels.get(part, _FIELD_LABELS.get(part, part.replace("_", " ").capitalize()))
    return "Value"


def _is_ip_error(err_type: str, msg: str) -> bool:
    lowered = msg.lower()
    return (
        err_type.startswith("ip_")
        or "ipv4" in lowered
        or "ipv6" in lowered
        or "ip address" in lowered
    )


def _message(error: dict[str, object], labels: dict[str, str]) -> str:
    loc = tuple(error.get("loc") or ())
    label = _label(loc, labels)
    err_type = str(error.get("type") or "")
    ctx = error.get("ctx") if isinstance(error.get("ctx"), dict) else {}
    msg = str(error.get("msg", "")).removeprefix("Value error, ").strip()

    if err_type in {"missing", "string_too_short"}:
        min_length = ctx.get("min_length")
        if err_type == "string_too_short" and min_length not in (None, 1):
            return f"{label} must be at least {min_length} characters."
        return f"{label} is required."

    if _is_ip_error(err_type, msg):
        raw = error.get("input")
        if isinstance(raw, str) and 0 < len(raw) <= 64 and "\n" not in raw:
            return f"IP address '{raw}' is not valid."
        return f"{label} must be a valid IP address."

    template = _TYPE_MESSAGES.get(err_type)
    if template:
        return template.format(
            label=label, **{k: v for k, v in ctx.items() if isinstance(v, (str, int, float))}
        )

    if err_type.startswith("url") or "url" in msg.lower():
        return f"{label} must be a valid URL."
    if err_type in {"greater_than_equal", "greater_than", "less_than_equal", "less_than"}:
        limit = ctx.get("ge", ctx.get("gt", ctx.get("le", ctx.get("lt"))))
        if limit is not None:
            comparator = {
                "greater_than_equal": "at least",
                "greater_than": "greater than",
                "less_than_equal": "at most",
                "less_than": "less than",
            }[err_type]
            return f"{label} must be {comparator} {limit}."

    if err_type == "value_error" and msg and not any(m in msg.lower() for m in _UNSAFE_MARKERS):
        if msg[0].islower():
            msg = msg[0].upper() + msg[1:]
        return msg

    return f"{label} is invalid."


def validation_message(exc: Exception, *, labels: dict[str, str] | None = None) -> str:
    """Convert validation/service errors into short, user-safe sentences."""
    if isinstance(exc, ValidationError):
        labels_map = dict(labels or {})
        messages: list[str] = []
        for error in exc.errors(include_url=False):
            message = _message(error, labels_map)
            if message not in messages:
                messages.append(message)
        return " ".join(messages) if messages else "The submitted values are invalid."
    text = str(exc).strip()
    if any(marker in text.lower() for marker in _UNSAFE_MARKERS):
        return "The submitted values are invalid."
    return text or "The submitted values are invalid."
