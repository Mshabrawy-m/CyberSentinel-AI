"""Slow end-to-end resource regression for the capped production event path."""

import pytest

from modules.diagnostics import read_process_memory, run_load_test
from modules.soc.event_store import PROJECT_EVENT_CAP

# CI retained about 158 MiB after cleanup; allow measured allocator variance.
RSS_CLEANUP_MARGIN_KIB = 192 * 1024


@pytest.mark.slow
def test_fifty_thousand_clf_rows_cleanup_within_documented_rss_margin():
    baseline = read_process_memory()
    if baseline is None or baseline.rss_kib is None:
        pytest.skip("Process RSS is unavailable on this platform.")

    result = run_load_test(50_000)
    if (
        result.rss_after_cleanup is None
        or result.rss_after_cleanup.rss_kib is None
        or result.rss_after_trim is None
        or result.rss_after_trim.rss_kib is None
    ):
        pytest.skip("Post-cleanup or post-trim process RSS is unavailable on this platform.")

    assert PROJECT_EVENT_CAP == 50_000
    assert result.rows == result.parsed == PROJECT_EVENT_CAP
    assert result.rss_after_cleanup.rss_kib <= baseline.rss_kib + RSS_CLEANUP_MARGIN_KIB
    assert result.rss_after_trim.rss_kib <= baseline.rss_kib + RSS_CLEANUP_MARGIN_KIB
