"""Typed design tokens shared by Streamlit UI components."""

from typing import Final, Literal, NamedTuple

from core.models import CorrelationState, Severity


class ColorToken(NamedTuple):
    accent: str
    background: str
    text: str


SeverityBadgeColor = Literal["red", "orange", "yellow", "blue", "gray"]


PALETTE: Final[dict[str, str]] = {
    "background": "#F6F4EF",
    "surface": "#FFFFFF",
    "sunken": "#ECE9E1",
    "border": "#D9D5CA",
    "text": "#1E2127",
    "muted": "#5F6670",
    "ink": "#1E2A38",
}

SEVERITY_COLORS: Final[dict[Severity, ColorToken]] = {
    Severity.CRITICAL: ColorToken("#9F1239", "#F8E7EC", "#76112E"),
    Severity.HIGH: ColorToken("#C2410C", "#FCECE5", "#8F3109"),
    Severity.MEDIUM: ColorToken("#B7791F", "#F7F0E2", "#765016"),
    Severity.LOW: ColorToken("#3F6B8C", "#E8EFF4", "#2E4E67"),
    Severity.INFO: ColorToken("#6B7280", "#ECEEF0", "#4B515B"),
}

SEVERITY_BADGE_COLORS: Final[dict[Severity, SeverityBadgeColor]] = {
    Severity.CRITICAL: "red",
    Severity.HIGH: "orange",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
    Severity.INFO: "gray",
}

CORRELATION_STATE_COLORS: Final[dict[CorrelationState, str]] = {
    CorrelationState.NO_RELATED_EVIDENCE: "#6B7280",
    CorrelationState.POTENTIALLY_RELATED: "#B7791F",
    CorrelationState.CORROBORATED: "#C2410C",
    CorrelationState.CONFIRMED: "#9F1239",
}

SPACING: Final[dict[str, int]] = {
    "1": 4,
    "2": 8,
    "3": 12,
    "4": 16,
    "6": 24,
    "8": 32,
}

RADIUS_PX: Final[int] = 4
