"""Pure unit tests for the DEV-ONLY screenshot capture tool."""

from pathlib import Path

from tools.capture_screenshots import (
    CaptureResult,
    _is_busy_body,
    build_page_url,
    demo_empty_state_issue,
    exit_code,
    format_report,
    is_blank_body,
    page_target_url,
    registered_pages,
    screenshot_filename,
    screenshot_path,
)

ROOT = Path(__file__).resolve().parents[1]


def test_registered_pages_reuses_app_navigation_registry():
    pages = registered_pages(ROOT / "app.py")
    url_paths = [page.url_path for page in pages]
    assert len(url_paths) == 15
    assert "overview" in url_paths
    assert "red-to-blue" in url_paths
    assert "vulnerabilities" in url_paths
    assert "audit-log" in url_paths
    assert len(set(url_paths)) == len(url_paths)


def test_build_page_url_handles_trailing_slashes():
    assert build_page_url("http://127.0.0.1:8501/", "/red-to-blue") == (
        "http://127.0.0.1:8501/red-to-blue"
    )
    assert build_page_url("http://127.0.0.1:8501", "overview") == (
        "http://127.0.0.1:8501/overview"
    )


def test_page_target_url_maps_default_page_to_root():
    assert page_target_url("http://127.0.0.1:8501/", "overview", "overview") == (
        "http://127.0.0.1:8501/"
    )
    assert page_target_url("http://127.0.0.1:8501", "red-to-blue", "overview") == (
        "http://127.0.0.1:8501/red-to-blue"
    )


def test_screenshot_filename_and_path_scheme():
    assert screenshot_filename("overview", "desktop") == "overview-desktop.png"
    assert screenshot_filename("red-to-blue", "mobile") == "red-to-blue-mobile.png"
    assert screenshot_filename("nested/page", "desktop") == "nested-page-desktop.png"
    assert screenshot_path(Path("docs/screenshots"), "vulnerabilities", "desktop") == Path(
        "docs/screenshots/vulnerabilities-desktop.png"
    )


def test_exit_code_logic():
    clean = [CaptureResult(page="overview-desktop", status=200)]
    assert exit_code(clean) == 0
    failed = CaptureResult(page="red-to-blue-desktop", status=200, exception="boom")
    assert exit_code([*clean, failed]) == 1
    assert exit_code([*clean, CaptureResult(page="alerts-mobile", status=200, blank=True)]) == 1
    assert exit_code([CaptureResult(page="missing-desktop", status=None)]) == 1
    assert exit_code([CaptureResult(page="bad-mobile", status=500)]) == 1


def test_demo_empty_state_issue_detects_missing_demo_data():
    assert demo_empty_state_issue("overview", "Overview\nNo project exists. Create a project")
    assert demo_empty_state_issue("alerts", "Alerts\nNo alerts are available. Import logs")
    assert demo_empty_state_issue(
        "red-to-blue",
        "Red-to-Blue\nNo correlation can be assessed. Import a finding",
    )
    assert demo_empty_state_issue("vulnerabilities", "Vulnerabilities\nSome text") == ""
    assert demo_empty_state_issue("settings", "No project exists.") == ""


def test_format_report_includes_exception_and_blank_marker():
    report = format_report(
        [
            CaptureResult(page="overview-desktop", status=200),
            CaptureResult(page="red-to-blue-desktop", status=200, exception="Traceback | line 1"),
            CaptureResult(page="alerts-mobile", status=200, blank=True),
        ]
    )
    assert "| page | status | exception |" in report
    assert "| overview-desktop | 200 |  |" in report
    assert 'Traceback \\| line 1' in report
    assert "blank body" in report


def test_is_blank_body():
    assert is_blank_body("")
    assert is_blank_body("Please wait...")
    assert not is_blank_body("Overview evidence and missing data")


def test_is_busy_body_detects_in_progress_reruns():
    assert _is_busy_body("Overview evidence", running_widgets=1)
    assert _is_busy_body("Running enabled rules…")
    assert _is_busy_body("Please wait...")
    assert not _is_busy_body("Detection run complete", running_widgets=0)


def test_playwright_is_dev_only():
    prod = (ROOT / "requirements.txt").read_text(encoding="utf-8").lower()
    dev = (ROOT / "requirements-dev.txt").read_text(encoding="utf-8").lower()
    assert "playwright" not in prod
    assert "playwright==" in dev

