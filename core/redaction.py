"""Session-local pseudonyms and irreversible secret masking for outbound summaries."""

import ipaddress
import re
from typing import Any

_MASK = "[REDACTED]"
_SECRET_KEYS = {
    "authorization", "cookie", "set-cookie", "token", "access_token", "refresh_token",
    "api_key", "apikey", "password", "passwd", "secret", "client_secret", "private_key",
}
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
_HEADER = re.compile(r"(?im)\b(authorization|cookie|set-cookie)\s*:\s*[^\r\n]+")
_SECRET_VALUE = re.compile(
    r"(?i)(\b(?:password|passwd|token|access_token|refresh_token|api[-_]?key|secret)\b"
    r"\s*[=:]\s*)(?:\[REDACTED\]|\"[^\"]*\"|'[^']*'|[^\s,;&}\]]+)"
)
_JSON_SECRET = re.compile(
    r'(?i)("(?:authorization|cookie|token|api[-_]?key|password|passwd|secret)"\s*:\s*)'
    r'"(?:\\.|[^"\\])*"'
)
_LONG_SECRET = re.compile(r"(?<![A-Za-z0-9_])[A-Fa-f0-9]{32,}(?![A-Za-z0-9_])")
_BASE64 = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9_])")
_EMAIL = re.compile(r"\b[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6 = re.compile(r"(?<![\w:])[0-9A-Fa-f:]{2,}(?![\w:])")
_HOST = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
                   r"[A-Za-z]{2,63}\b")
_USER = re.compile(r"(?i)(\b(?:user(?:name)?|account)\s*[=:]\s*|\bfor (?:invalid user )?)"
                   r"([A-Za-z0-9_.@-]+)")
_PLACEHOLDER = re.compile(r"\b(?:IP|HOST|USER|EMAIL)_\d+\b")


class Redactor:
    """Keep reversible identifiers in memory for one user session. Secrets are never retained."""

    def __init__(self) -> None:
        self._forward: dict[tuple[str, str], str] = {}
        self._reverse: dict[str, str] = {}
        self._counts: dict[str, int] = {}

    def _pseudonym(self, kind: str, value: str) -> str:
        if _PLACEHOLDER.fullmatch(value):
            return value
        key = (kind, value.casefold() if kind in {"HOST", "EMAIL"} else value)
        if key not in self._forward:
            self._counts[kind] = self._counts.get(kind, 0) + 1
            token = f"{kind}_{self._counts[kind]}"
            self._forward[key] = token
            self._reverse[token] = value
        return self._forward[key]

    def redact_text(self, value: str) -> str:
        value = _PRIVATE_KEY.sub(_MASK, value)
        value = _JSON_SECRET.sub(lambda match: f'{match.group(1)}"{_MASK}"', value)
        value = _HEADER.sub(lambda match: f"{match.group(1)}: {_MASK}", value)
        value = _SECRET_VALUE.sub(lambda match: f"{match.group(1)}{_MASK}", value)
        value = _LONG_SECRET.sub(_MASK, value)
        value = _BASE64.sub(_MASK, value)
        value = _EMAIL.sub(lambda match: self._pseudonym("EMAIL", match.group()), value)

        def replace_ip(match: re.Match[str]) -> str:
            try:
                address = ipaddress.ip_address(match.group())
            except ValueError:
                return match.group()
            return self._pseudonym("IP", str(address))

        value = _IPV4.sub(replace_ip, value)
        value = _IPV6.sub(replace_ip, value)
        value = _USER.sub(
            lambda match: match.group(1) + self._pseudonym("USER", match.group(2)), value
        )
        value = _HOST.sub(lambda match: self._pseudonym("HOST", match.group()), value)
        for (kind, original), token in self._forward.items():
            if kind in {"USER", "HOST"} and len(original) >= 2:
                flags = re.IGNORECASE if kind == "HOST" else 0
                value = re.sub(rf"(?<!\w){re.escape(original)}(?!\w)", token, value, flags=flags)
        return value

    def redact(self, value: Any, *, key: str = "") -> Any:
        """Redact JSON-compatible values while retaining their structure."""
        self._register_fields(value, key)
        return self._redact(value, key)

    def _register_fields(self, value: Any, key: str) -> None:
        normalized = key.casefold().replace("-", "_")
        if normalized in {item.replace("-", "_") for item in _SECRET_KEYS}:
            return
        if isinstance(value, dict):
            for child_key, child in value.items():
                self._register_fields(child, str(child_key))
        elif isinstance(value, list):
            for child in value:
                self._register_fields(child, key)
        elif isinstance(value, str) and value:
            if normalized in {"user", "username", "account"}:
                self._pseudonym("USER", value)
            elif normalized in {"host", "hostname", "hostnames"}:
                self._pseudonym("HOST", value)

    def _redact(self, value: Any, key: str) -> Any:
        normalized = key.casefold().replace("-", "_")
        if normalized in {item.replace("-", "_") for item in _SECRET_KEYS}:
            return _MASK
        if isinstance(value, dict):
            return {self.redact_text(str(k)): self._redact(v, str(k)) for k, v in value.items()}
        if isinstance(value, list):
            return [self._redact(item, key) for item in value]
        if isinstance(value, str):
            if normalized in {"user", "username", "account"}:
                return self._pseudonym("USER", value) if value else value
            if normalized in {"host", "hostname", "hostnames"}:
                return self._pseudonym("HOST", value) if value else value
            return self.redact_text(value)
        return value

    def display_text(self, value: str) -> str:
        """Restore pseudonyms for local display only. Never use on an outbound payload."""
        return _PLACEHOLDER.sub(
            lambda match: self._reverse.get(match.group(), match.group()), value
        )
