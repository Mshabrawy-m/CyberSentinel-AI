"""Pure diagnostics helpers; load tests use an isolated, temporary event store."""

from __future__ import annotations

import ctypes
import gc
import os
import platform
import re
import time
from dataclasses import dataclass
from pathlib import Path

from core.memory import release_memory
from core.models import SecurityEvent
from core.repositories.in_memory import InMemoryRepository
from modules.detection import DetectionEngine
from modules.detection.loader import load_rules
from modules.soc.event_store import PROJECT_EVENT_CAP, EventStore
from modules.soc.parsers.clf import parse_clf_logs
from tools.gen_demo_data import build_synthetic_clf_payload

MAX_LOAD_TEST_ROWS = 50_000
MAX_UPLOAD_BYTES = 20 * 1024 * 1024
_MEMORY_LINE = re.compile(r"^(VmRSS|VmHWM):\s+(\d+)\s+kB\s*$", re.MULTILINE)


@dataclass(frozen=True)
class ProcessMemory:
    rss_kib: int | None
    peak_kib: int | None


@dataclass(frozen=True)
class LoadTestResult:
    rows: int
    parsed: int
    alerts: int
    parse_seconds: float
    detection_seconds: float
    rss_before: ProcessMemory | None
    rss_after_detection: ProcessMemory | None
    rss_after_cleanup: ProcessMemory | None
    rss_after_trim: ProcessMemory | None


def read_process_memory(path: Path | None = None) -> ProcessMemory | None:
    """Read process RSS and peak RSS on Windows or Linux, or an explicit status file."""
    if path is None and os.name == "nt":
        return _read_windows_process_memory()
    status_path = Path("/proc/self/status") if path is None else path
    try:
        contents = status_path.read_text(encoding="ascii")
    except (OSError, UnicodeError):
        return None
    values = {name: int(value) for name, value in _MEMORY_LINE.findall(contents)}
    return ProcessMemory(values.get("VmRSS"), values.get("VmHWM"))


def _read_windows_process_memory() -> ProcessMemory | None:
    """Read Windows working-set counters without adding a runtime dependency."""
    from ctypes import wintypes

    class ProcessMemoryCounters(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
            ("PrivateUsage", ctypes.c_size_t),
        ]

    counters = ProcessMemoryCounters()
    counters.cb = ctypes.sizeof(counters)
    psapi = ctypes.WinDLL("Psapi.dll")
    psapi.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(ProcessMemoryCounters),
        wintypes.DWORD,
    ]
    succeeded = psapi.GetProcessMemoryInfo(
        ctypes.windll.kernel32.GetCurrentProcess(),
        ctypes.byref(counters),
        counters.cb,
    )
    if not succeeded:
        return None
    return ProcessMemory(
        rss_kib=counters.WorkingSetSize // 1024,
        peak_kib=counters.PeakWorkingSetSize // 1024,
    )


def run_load_test(count: int = MAX_LOAD_TEST_ROWS) -> LoadTestResult:
    """Parse and detect synthetic CLF rows without storing them in user projects."""
    if not 1 <= count <= MAX_LOAD_TEST_ROWS:
        raise ValueError(f"Load test count must be between 1 and {MAX_LOAD_TEST_ROWS:,}.")
    if count > PROJECT_EVENT_CAP:
        raise ValueError("Load test exceeds the EventStore project row cap.")
    rss_before = read_process_memory()
    raw = build_synthetic_clf_payload(count)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise ValueError("Generated CLF input exceeds the configured 20 MiB cap.")
    parse_started = time.perf_counter()
    parsed = parse_clf_logs(
        raw,
        "diagnostics_load_test.log",
        project_id="PRJ-diagnostics-temporary",
        asset_id="AST-diagnostics-temporary",
        timezone_name="UTC",
    )
    parse_seconds = time.perf_counter() - parse_started
    if parsed.status != "ok" or len(parsed.events) != count:
        raise ValueError(
            "Temporary CLF parse did not accept all generated rows: "
            f"{parsed.errors[:3]}"
        )
    temporary_repository = InMemoryRepository(SecurityEvent)
    temporary_store = EventStore(temporary_repository)
    committed = temporary_store.add_many("PRJ-diagnostics-temporary", parsed.events)
    if committed.imported > PROJECT_EVENT_CAP:
        raise ValueError("Temporary EventStore exceeded its configured project row cap.")
    parsed_count = committed.imported
    del parsed, committed, raw
    release_memory()
    detection_started = time.perf_counter()
    rules = load_rules("data/rules")
    columns = DetectionEngine.required_event_columns(rules)
    frame = temporary_store.dataframe_for_project(
        "PRJ-diagnostics-temporary",
        columns=columns,
    )
    result = DetectionEngine().run(frame, rules, timezone_name="UTC")
    detection_seconds = time.perf_counter() - detection_started
    alert_count = len(result.alerts)
    rss_after_detection = read_process_memory()
    del frame, result, rules, temporary_store, temporary_repository
    gc.collect()
    rss_after_cleanup = read_process_memory()
    release_memory()
    rss_after_trim = read_process_memory()
    return LoadTestResult(
        rows=count,
        parsed=parsed_count,
        alerts=alert_count,
        parse_seconds=parse_seconds,
        detection_seconds=detection_seconds,
        rss_before=rss_before,
        rss_after_detection=rss_after_detection,
        rss_after_cleanup=rss_after_cleanup,
        rss_after_trim=rss_after_trim,
    )


def runtime_versions() -> tuple[str, str]:
    """Return Python and installed Streamlit versions without external calls."""
    import streamlit

    return platform.python_version(), streamlit.__version__
