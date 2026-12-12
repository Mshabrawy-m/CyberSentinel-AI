"""Deterministic identifiers, content hashes, and record deduplication keys."""

import hashlib
import json
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel

_PREFIX_PATTERN = re.compile(r"^[A-Z][A-Z0-9]*$")
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def content_hash(content: str | bytes | Mapping[str, Any] | BaseModel) -> str:
    """Return a lowercase SHA-256 digest for bytes, text, or canonical JSON data."""
    if isinstance(content, bytes):
        payload = content
    elif isinstance(content, str):
        payload = content.encode("utf-8")
    else:
        value = content.model_dump(mode="json") if isinstance(content, BaseModel) else content
        payload = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def id_from_hash(prefix: str, digest: str) -> str:
    """Build a stable ``PREFIX-<first 8 hex>`` ID from a SHA-256 digest."""
    if not _PREFIX_PATTERN.fullmatch(prefix):
        raise ValueError(
            "prefix must start with an uppercase letter and contain uppercase letters or digits"
        )
    if not _SHA256_PATTERN.fullmatch(digest):
        raise ValueError("digest must be a lowercase 64-character SHA-256 hex string")
    return f"{prefix}-{digest[:8]}"


def stable_id(prefix: str, content: str | bytes | Mapping[str, Any] | BaseModel) -> str:
    """Hash content deterministically and return its prefixed short identifier."""
    return id_from_hash(prefix, content_hash(content))


def finding_dedup_key(
    source: str,
    asset: str,
    plugin_or_cwe: str,
    uri: str,
    method: str,
    param: str,
) -> str:
    """Return the Addendum §5 pentest finding key."""
    return _joined_hash((source, asset, plugin_or_cwe, uri, method, param))


def event_dedup_key(
    ts: datetime | str,
    src_ip: str,
    method: str,
    uri: str,
    status: int | str,
    raw_line_hash: str,
) -> str:
    """Return the Addendum §5 normalized event key."""
    timestamp = _format_timestamp(ts)
    return _joined_hash((timestamp, src_ip, method, uri, str(status), raw_line_hash))


def _joined_hash(parts: tuple[str, ...]) -> str:
    if any(not isinstance(part, str) for part in parts):
        raise TypeError("dedup key components must be strings")
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def _format_timestamp(ts: datetime | str) -> str:
    if isinstance(ts, str):
        return ts
    if ts.tzinfo is None or ts.utcoffset() is None:
        raise ValueError("event timestamp must include a timezone")
    return ts.astimezone(timezone.utc).isoformat()
