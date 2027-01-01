"""Regression tests for app shell layout decisions."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_sidebar_uses_auto_initial_state():
    source = (ROOT / "app.py").read_text(encoding="utf-8")
    assert 'initial_sidebar_state="auto"' in source
    assert 'initial_sidebar_state="expanded"' not in source


def test_sidebar_toggle_not_hidden_by_css():
    css = (ROOT / "ui" / "theme" / "styles.css").read_text(encoding="utf-8")
    hidden_selectors = []
    for block in css.split("}"):
        if "display: none" not in block:
            continue
        selector = block.split("{", 1)[0]
        hidden_selectors.append(selector)
    combined = "\n".join(hidden_selectors)
    assert "collapsedControl" not in combined
    assert "stExpandSidebarButton" not in combined
    assert "stSidebarCollapseButton" not in combined

def test_typography_scale_h1_and_subtitle():
    css = (ROOT / "ui" / "theme" / "styles.css").read_text(encoding="utf-8")
    assert "h1 { font-size: 24px; }" in css
    assert "font-weight: 600;" in css
    assert ".cs-page-subtitle" in css
    assert "font-size: 15px;" in css
