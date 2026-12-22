"""Workspace settings and opt-in, isolated runtime diagnostics."""

import streamlit as st

from core.models import AgentRun, Alert, Finding, Project, SecurityEvent
from core.repositories.session import (
    ai_configuration,
    ai_enabled,
    session_repository,
    set_ai_consent,
)
from integrations.llm import check_groq_connection, format_connection_check
from modules.diagnostics import read_process_memory, run_load_test, runtime_versions
from modules.soc.event_store import EventStore
from ui.components import empty_state, page_header


def _memory_text(value) -> str:
    if value is None:
        return "n/a on this OS"
    return f"{value.rss_kib:,} KiB" if value.rss_kib is not None else "n/a on this OS"


page_header(
    "Settings",
    "Review settings used by this local workspace.",
    key="settings",
)
projects = session_repository(Project).list()
if not projects:
    empty_state("No project settings are available. Create a project before setting its scope.")

st.subheader("AI")
configuration = ai_configuration()
consent = st.checkbox(
    "Send redacted evidence summaries to Groq", value=ai_enabled(), key="settings-ai-consent"
)
set_ai_consent(consent)
st.caption(f"Groq key configured: {'yes' if configuration.key_configured else 'no'}")
st.caption(f"Model names configured: {'yes' if configuration.models_configured else 'no'}")
if st.button(
    "Test AI connection",
    key="settings-ai-connection",
    disabled=not (
        consent and configuration.key_configured and configuration.models_configured
    ),
):
    with st.status("Checking the configured Groq main model…", expanded=False) as status:
        result = check_groq_connection(configuration, model=configuration.model_main)
        status.update(
            label="AI connection check complete",
            state="complete" if result.passed else "error",
        )
    message = format_connection_check(
        result, configured_secret=configuration.api_key.get_secret_value()
    )
    if result.passed:
        st.success(message)
    else:
        st.error(message)
runs = session_repository(AgentRun).list()
last_run = max(runs, key=lambda run: (run.created_at, run.id), default=None)
remaining = 6 - last_run.model_calls if last_run else 6
st.caption(f"Last run call budget remaining: {remaining} of 6. A new run starts with 6 calls.")

event_repository = session_repository(SecurityEvent)
event_columns = event_repository.columnar(("id", "project_id"))
event_count = len(event_columns["id"])
finding_count = len(session_repository(Finding).columnar(("id",))["id"])
alert_count = len(session_repository(Alert).columnar(("id",))["id"])
event_store = EventStore(event_repository)
project_ids = sorted({project_id for project_id in event_columns["project_id"] if project_id})
estimated_bytes = sum(
    event_store.estimate(project_id, []).total_memory_bytes for project_id in project_ids
)
python_version, streamlit_version = runtime_versions()
memory = read_process_memory()

with st.expander("Diagnostics", expanded=False):
    st.caption(f"Python {python_version} · Streamlit {streamlit_version}")
    if memory is None:
        st.caption("Process RSS and peak: n/a on this OS")
    else:
        current = f"{memory.rss_kib:,} KiB" if memory.rss_kib is not None else "n/a"
        peak = f"{memory.peak_kib:,} KiB" if memory.peak_kib is not None else "n/a"
        st.caption(f"Process RSS: {current} · peak VmHWM: {peak}")
    st.caption(
        f"Session records: {event_count:,} events · {finding_count:,} findings · "
        f"{alert_count:,} alerts"
    )
    st.caption(f"EventStore estimated bytes: {estimated_bytes:,}")
    if st.button("Run load test", key="diagnostics-run-load-test"):
        with st.status(
            "Parsing and detecting on a temporary 50,000-row store…", expanded=True
        ) as status:
            result = run_load_test()
            st.write(f"Parsed {result.parsed:,} of {result.rows:,} CLF rows.")
            st.write(f"Parse: {result.parse_seconds:.3f} seconds.")
            st.write(
                f"Detection: {result.detection_seconds:.3f} seconds; "
                f"{result.alerts:,} alerts."
            )
            st.write(f"RSS before: {_memory_text(result.rss_before)}")
            st.write(f"RSS after detection: {_memory_text(result.rss_after_detection)}")
            peak = result.rss_after_detection.peak_kib if result.rss_after_detection else None
            peak_text = f"{peak:,} KiB" if peak is not None else "n/a on this OS"
            st.write(f"Peak RSS (VmHWM): {peak_text}")
            st.write(f"RSS after cleanup: {_memory_text(result.rss_after_cleanup)}")
            st.write(f"RSS after trim: {_memory_text(result.rss_after_trim)}")
            status.update(
                label="Temporary load test complete; temporary records discarded",
                state="complete",
            )
    st.caption(
        "Run the load test sparingly; memory may stay resident after cleanup because the "
        "allocator keeps freed pages"
    )
