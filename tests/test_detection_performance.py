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
    frame = pd.DataFrame(
        {
            "id": [f"EVT-{index:08x}" for index in range(count)],
            "ts": pd.date_range(datetime(2026, 12, 17, tzinfo=UTC), periods=count, freq="s"),
            "assessment_activity": np.zeros(count, dtype=bool),
            "src_ip": np.resize(np.array(["192.0.2.10", "198.51.100.20"]), count),
            "dest_ip": None,
            "dest_port": None,
            "src_port": None,
            "user": np.resize(np.array(["analyst", "guest"]), count),
            "method": "GET",
            "uri": "/health",
            "query": "",
            "status": 200,
            "ua": "SyntheticBrowser/1.0",
            "action": "http_request",
            "outcome": "success",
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
    assert set(result.not_applicable) == {"R006"}
    assert elapsed < 30
