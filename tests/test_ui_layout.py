"""Regression tests for app shell layout decisions."""

import re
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


def test_notice_strip_text_contrast_meets_aa():
    css = (ROOT / "ui" / "theme" / "styles.css").read_text(encoding="utf-8")
    tokens = dict(re.findall(r"--cs-([a-z]+): (#[0-9A-Fa-f]{6});", css))
    notice_block = css.split(".cs-notice-strip", 1)[1].split("}", 1)[0]
    assert "var(--cs-muted)" in notice_block
    assert "font-size: 13px;" in notice_block

    def luminance(color: str) -> float:
        channels = [int(color[index : index + 2], 16) / 255 for index in (1, 3, 5)]
        linear = [
            value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4
            for value in channels
        ]
        return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]

    for background in ("bg", "surface", "sunken"):
        lighter, darker = sorted(
            [luminance(tokens["muted"]), luminance(tokens[background])], reverse=True
        )
        assert (lighter + 0.05) / (darker + 0.05) >= 4.5


def test_sidebar_wordmark_present():
    source = (ROOT / "app.py").read_text(encoding="utf-8")
    assert "CyberSentinel AI" in source
    assert "Evidence-based security analysis" in source
    css = (ROOT / "ui" / "theme" / "styles.css").read_text(encoding="utf-8")
    assert ".cs-wordmark-name" in css
    assert ".cs-wordmark-tagline" in css


def test_navigation_icons_unique_and_valid():
    import streamlit.material_icon_names as icon_module

    source = (ROOT / "app.py").read_text(encoding="utf-8")
    raw = Path(icon_module.__file__).read_text(encoding="utf-8")
    start = raw.index("MATERIAL ICON NAMES START")
    end = raw.index("MATERIAL ICON NAMES END")
    valid = set(re.findall(r'"([a-z0-9_]+)"', raw[start:end]))
    icons = re.findall(r'icon=":material/([a-z0-9_]+):"', source)
    assert len(icons) == 15
    assert len(set(icons)) == 15
    assert set(icons).issubset(valid)
