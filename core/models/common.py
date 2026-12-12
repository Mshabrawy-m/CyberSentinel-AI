"""Shared strict types and validation helpers for domain models."""

from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Annotated, Any

from pydantic import BeforeValidator


def _parse_ip(value: Any) -> IPv4Address | IPv6Address:
    if not isinstance(value, (str, IPv4Address, IPv6Address)):
        raise ValueError("IP addresses must be supplied as text or an IP address object")
    try:
        return ip_address(value)
    except ValueError as exc:
        raise ValueError("must be a valid IPv4 or IPv6 address") from exc


StrictIP = Annotated[IPv4Address | IPv6Address, BeforeValidator(_parse_ip)]


def ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must include a timezone")
    if value.utcoffset().total_seconds() != 0:
        raise ValueError("timestamp must be normalized to UTC")
    return value.astimezone(timezone.utc)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)
