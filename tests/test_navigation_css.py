"""Prevent custom CSS from hiding Streamlit navigation and sidebar controls."""

import re
from pathlib import Path

STYLESHEET = Path(__file__).parents[1] / "ui" / "theme" / "styles.css"
NAVIGATION_SELECTORS = (
    "stHeader",
    "stToolbar",
    "stSidebarNav",
    "stSidebarCollapsedControl",
    "stExpandSidebarButton",
    "stSidebar",
)
HIDE_DECLARATION = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden)", re.IGNORECASE
)


def test_stylesheet_never_hides_navigation_or_sidebar_controls():
    css = STYLESHEET.read_text(encoding="utf-8")
    rules = re.finditer(r"([^{}]+)\{([^{}]*)\}", css)

    hidden_navigation_rules = [
        selectors.strip()
        for rule in rules
        if HIDE_DECLARATION.search(rule.group(2))
        for selectors in (rule.group(1),)
        if any(selector in selectors for selector in NAVIGATION_SELECTORS)
    ]

    assert hidden_navigation_rules == []
