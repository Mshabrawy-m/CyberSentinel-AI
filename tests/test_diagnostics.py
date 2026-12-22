"""Resource diagnostics parsing, isolated workload, and Settings UI checks."""

import os

from streamlit.testing.v1 import AppTest

import modules.diagnostics as diagnostics
from modules.diagnostics import (
    LoadTestResult,
    ProcessMemory,
    read_process_memory,
    run_load_test,
)


def test_proc_status_reader_parses_rss_and_peak_from_fake_file(tmp_path):
    status = tmp_path / "status"
    status.write_text(
        "Name:\tpython\nVmPeak:\t9000 kB\nVmRSS:\t2048 kB\nVmHWM:\t4096 kB\n",
        encoding="ascii",
    )
    memory = read_process_memory(status)
    assert memory is not None
    assert memory.rss_kib == 2048
    assert memory.peak_kib == 4096


def test_proc_status_reader_returns_unavailable_for_missing_file(tmp_path):
    assert read_process_memory(tmp_path / "missing") is None


def test_small_load_test_uses_parser_and_detection_without_user_store():
    result = run_load_test(20)
    assert result.rows == result.parsed == 20
    assert result.parse_seconds >= 0
    assert result.detection_seconds >= 0
    assert result.rss_before is None or result.rss_before.peak_kib is not None
    assert result.rss_after_cleanup is None or result.rss_after_cleanup.rss_kib is not None
    assert result.rss_after_trim is None or result.rss_after_trim.rss_kib is not None
    if os.name == "nt":
        assert result.rss_before is not None
        assert result.rss_after_detection is not None
        assert result.rss_after_cleanup is not None
        assert result.rss_after_trim is not None


def test_settings_page_shows_diagnostics_controls():
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/settings.py").run(timeout=10)
    assert not app.exception
    assert any(item.label == "Diagnostics" for item in app.expander)
    assert any(item.label == "Run load test" for item in app.button)
    assert any(
        item.value.startswith("Run the load test sparingly;") for item in app.caption
    )


def test_settings_diagnostics_shows_rss_after_trim(monkeypatch):
    measurement = ProcessMemory(rss_kib=1_000, peak_kib=1_200)
    result = LoadTestResult(
        rows=50_000,
        parsed=50_000,
        alerts=0,
        parse_seconds=1.0,
        detection_seconds=0.5,
        rss_before=measurement,
        rss_after_detection=measurement,
        rss_after_cleanup=measurement,
        rss_after_trim=measurement,
    )
    monkeypatch.setattr(diagnostics, "run_load_test", lambda: result)
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/settings.py").run(timeout=10)
    app.button(key="diagnostics-run-load-test").click().run(timeout=10)

    assert not app.exception
    assert any("RSS after trim: 1,000 KiB" in item.value for item in app.markdown)
