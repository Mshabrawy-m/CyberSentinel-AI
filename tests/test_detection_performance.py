"""Slow throughput check for the complete bundled detection rule set."""

import time
import tracemalloc
from datetime import UTC, datetime
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from modules.detection.engine import DetectionEngine
from modules.detection.loader import load_rules


@pytest.mark.slow
def test_all_rules_on_fifty_thousand_events_under_thirty_seconds():
    count = 50_000
    row_ids = np.arange(count)
    frame = pd.DataFrame(
        {
            "id": [f"EVT-{index:08x}" for index in range(count)],
            "ts": pd.date_range(datetime(2026, 12, 17, tzinfo=UTC), periods=count, freq="s"),
            "assessment_activity": np.zeros(count, dtype=bool),
            "src_ip": "203.0.113.9",
            "dest_ip": None,
            "dest_port": row_ids % 250 + 1,
            "src_port": None,
            "user": np.array([f"user-{index % 20}" for index in range(count)]),
            "method": "GET",
            "uri": "/admin/search?q=union%20select&file=..%2f..%2fetc%2fpasswd&x=%3cscript%3e",
            "query": "union%20select&file=..%2f..%2fetc%2fpasswd&x=%3cscript%3e",
            "status": np.where(row_ids % 2 == 0, 500, 404),
            "ua": "nikto/1.0",
            "action": "ssh_authentication",
            "outcome": np.where(row_ids % 2 == 0, "failed_password", "accepted_password"),
            "tags": None,
        }
    )
    rules = load_rules(Path(__file__).parents[1] / "data/rules")
    tracemalloc.start()
    started = time.perf_counter()
    result = DetectionEngine().run(frame, rules, ioc_ips={"203.0.113.9"})
    elapsed = time.perf_counter() - started
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print(
        f"P8 detection benchmark: {count:,} events, {len(rules)} rules, "
        f"{elapsed:.3f}s, {peak_bytes / (1024 * 1024):.1f} MiB traced peak, "
        f"{len(result.alerts)} alerts"
    )
    assert not result.not_applicable
    assert result.alerts
    assert elapsed < 30
