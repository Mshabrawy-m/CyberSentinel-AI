"""Pure repository preflight checks shared by the command and its unit tests."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from typing import Mapping

_TOKEN_PATTERNS = {
    "groq_key": re.compile(rb"gsk_[A-Za-z0-9_-]{20,}"),
    "generic_key": re.compile(rb"sk-[A-Za-z0-9_-]{20,}"),
    "aws_key": re.compile(rb"AKIA[A-Z0-9]{16}"),
    "credential_assignment": re.compile(
        rb"""(?im)\b(?:api[_-]?key|APP_PASSCODE)\b\s*[:=]\s*["']([^"']{8,})["']"""
    ),
}
_PEM_HEADER = b"-----BEGIN PRIVATE KEY-----"
_PEM_END = b"-----END PRIVATE KEY-----"
_BASE64_BODY = re.compile(rb"[A-Za-z0-9+/=\r\n]{64,}")
_PLACEHOLDERS = {
    b"changeme",
    b"none",
    b"null",
    b"placeholder",
    b"replace_me",
    b"your_api_key",
}
_PINNED_REQUIREMENT = re.compile(
    r"^[A-Za-z0-9_.-]+\s*==\s*[A-Za-z0-9][A-Za-z0-9.!+_-]*"
    r"(?:\s*;\s*[^;\r\n]+)?$"
)
_HIDDEN_CSS_VALUE = re.compile(
    r"(?:display\s*:\s*none\b|visibility\s*:\s*hidden\b)",
    re.IGNORECASE,
)
_SECRET_NAME = re.compile(r"(?:KEY|TOKEN|SECRET|PASSCODE)", re.IGNORECASE)
_MODEL_NAME = re.compile(r"MODEL", re.IGNORECASE)
_EXAMPLE_ASSIGNMENT = re.compile(
    r"""^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$"""
)
_NAV_SELECTOR = re.compile(
    r"(?:stHeader|stToolbar|stSidebarNav|stSidebarCollapsedControl|"
    r"stExpandSidebarButton|stSidebar|sidebar[-_ ]?(?:nav|toggle|collapsed|expand|control))",
    re.IGNORECASE,
)
_CSS_BLOCK = re.compile(r"([^{}]+)\{([^{}]*)\}")


@dataclass(frozen=True)
class SecretScan:
    """Credential candidate counts by tracked path and informational PEM headers."""

    findings: dict[str, int]
    pem_header_only: dict[str, int]

    @property
    def clean(self) -> bool:
        return not self.findings


def example_secret_values_are_empty(files: Mapping[str, str]) -> dict[str, int]:
    """Count non-empty secret-like assignments in tracked *.example files."""
    findings: dict[str, int] = {}
    for path, content in files.items():
        count = 0
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            match = _EXAMPLE_ASSIGNMENT.match(line)
            if not match:
                continue
            name, raw_value = match.group(1), match.group(2)
            if not _SECRET_NAME.search(name) or _MODEL_NAME.search(name):
                continue
            value = raw_value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
                value = value[1:-1]
            if value != "":
                count += 1
        if count:
            findings[path] = count
    return findings


def scan_secret_patterns(files: Mapping[str, bytes]) -> SecretScan:
    """Count credential-like material without returning or rendering matched values."""
    findings: dict[str, int] = {}
    informational: dict[str, int] = {}
    for path, content in files.items():
        secret_spans = {
            match.span()
            for name, pattern in _TOKEN_PATTERNS.items()
            if name != "credential_assignment"
            for match in pattern.finditer(content)
        }
        secret_spans.update(
            match.span(1)
            for match in _TOKEN_PATTERNS["credential_assignment"].finditer(content)
            if match.group(1).strip().lower() not in _PLACEHOLDERS
        )
        count = len(secret_spans)
        headers = 0
        for match in re.finditer(re.escape(_PEM_HEADER), content):
            body_start = match.end()
            body_end = content.find(_PEM_END, body_start)
            if body_end < 0:
                body_end = min(len(content), body_start + 8192)
            body = content[body_start:body_end]
            has_key_body = any(
                len(re.sub(rb"\s+", b"", candidate)) >= 64
                and re.fullmatch(rb"[A-Za-z0-9+/=]+", re.sub(rb"\s+", b"", candidate))
                for candidate in _BASE64_BODY.findall(body)
            )
            if has_key_body:
                count += 1
            else:
                headers += 1
        if count:
            findings[path] = count
        if headers:
            informational[path] = headers
    return SecretScan(findings=findings, pem_header_only=informational)


def requirements_are_pinned(requirements: Mapping[str, str]) -> bool:
    """Require every active dependency line to use an exact ``==`` version pin."""
    if not requirements:
        return False
    for contents in requirements.values():
        active_lines = [
            line.split("#", maxsplit=1)[0].strip()
            for line in contents.splitlines()
            if line.split("#", maxsplit=1)[0].strip()
        ]
        if not active_lines or any(
            not _PINNED_REQUIREMENT.fullmatch(line) for line in active_lines
        ):
            return False
    return True


def streamlit_config_is_sane(config_text: str, styles_text: str) -> bool:
    """Check the upload/toolbar settings and ensure CSS leaves navigation visible."""
    try:
        config = tomllib.loads(config_text)
    except tomllib.TOMLDecodeError:
        return False
    server = config.get("server", {})
    client = config.get("client", {})
    if server.get("maxUploadSize") != 20 or client.get("toolbarMode") != "minimal":
        return False
    stylesheet = re.sub(r"/\*.*?\*/", "", styles_text, flags=re.DOTALL)
    return not any(
        _NAV_SELECTOR.search(selectors) and _HIDDEN_CSS_VALUE.search(declarations)
        for selectors, declarations in _CSS_BLOCK.findall(stylesheet)
    )


def gate_is_human_verified(status_text: str, gate: str) -> bool:
    """Return whether STATUS has an explicitly checked human-verification line."""
    gate_name = re.escape(gate.upper().replace("GATE-", "GATE "))
    return bool(
        re.search(
            rf"(?im)^\s*-\s*\[x\][^\r\n]*\b{gate_name}\b"
            r"[^\r\n]*\bhuman[- ]verified\b",
            status_text,
        )
    )
