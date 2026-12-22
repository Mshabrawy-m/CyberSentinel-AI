# P13-6 Test Report

- **Run date:** 2026-12-22
- **Tested source commit:** `260361c3c11a0e10f4c4aec1ed51f84b365948a7`
- **Environment:** Windows, Python 3.12.10

## Results

| Check | Command / scope | Result |
|---|---|---|
| Full suite | `python -m pytest -q --durations=15` | **310 passed** in **128.48 s** |
| Ruff | `python -m ruff check .` | Passed |
| Dependency health | `python -m pip check` | No broken requirements |
| Source coverage | `pytest -q -m "not slow" --cov=agents --cov=core --cov=integrations --cov=modules --cov=tools --cov=ui --cov=app` | **307 passed, 3 deselected** in **216.00 s**; **87.2%** across 126 source files |
| Preflight | `python tools/preflight.py` on commit `260361c` | **10/10 checks passed** |

Coverage excluded the three slow throughput/resource tests to avoid measuring their time and memory limits under instrumentation; the full uninstrumented suite above includes all three. The report's coverage scope is all application source packages, not only security modules. The coverage run preceded the final test-only RSS-margin adjustment; production sources were unchanged.

## Slow-test timings

| Test | Duration |
|---|---:|
| `test_fifty_thousand_clf_lines_parse_within_time_and_memory_budget` | 21.59 s |
| `test_fifty_thousand_clf_rows_cleanup_within_documented_rss_margin` | 14.62 s |
| `test_all_rules_on_fifty_thousand_events_under_thirty_seconds` | 4.15 s |

The new resource test passed for 50,000 rows through the production CLF parser, temporary `EventStore`, and all detection rules. It enforces the 50,000 project cap and requires post-cleanup RSS to be no more than baseline plus the documented **192 MiB** margin; it skips if process RSS is unavailable. The margin includes headroom for allocator variance measured by CI. The existing EventStore boundary test verifies an import over the cap is rejected.

## Ten least-covered source modules

| Module | Line coverage |
|---|---:|
| `tools/gen_detection_holdout.py` | 0.0% |
| `tools/preflight.py` | 0.0% |
| `ui/pages/_shell.py` | 0.0% |
| `tools/build_mitre_subset.py` | 24.0% |
| `tools/evaluate_detection.py` | 50.7% |
| `agents/targets.py` | 58.2% |
| `ui/pages/pentest.py` | 66.3% |
| `tools/groq_smoke_test.py` | 73.1% |
| `ui/pages/settings.py` | 73.8% |
| `agents/tools.py` | 74.2% |

The focused security tests already cover parser limits and hostile inputs, redaction, passcode policy, bundle validation/trust, and formula-safe exports. No further security test was added solely to raise a coverage percentage.

## Preflight

The preflight run passed Ruff, fast pytest, `pip check`, tracked-file secret-pattern scan, Streamlit configuration/navigation checks, exact dependency pins, ignored/untracked secret-file checks, gate-tag policy, clean worktree, and published-upstream checks. It reported only informational PEM-header-only matches in `tests/test_preflight.py` and `tools/preflight_checks.py`; no key material was printed.

## Not covered / known limitations

- Validation against a real ZAP export remains pending.
- Live Groq behavior and metrics remain pending human Gate E testing; these tests use FakeProvider.
- Two post-optimization Cloud diagnostics were supplied by the human and recorded in ADR-001; they are observations, not a verified provider memory limit.
- Browser visual review is manual and has not been performed by AppTest.
- Synthetic data and a small authored holdout do not establish real-world detection performance; see [EVALUATION.md](EVALUATION.md).
