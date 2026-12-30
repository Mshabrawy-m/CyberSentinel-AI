"""Optional, evidence-grounded agent analysis and analyst review."""

import json

import streamlit as st

from agents.factory import (
    AGENT_INSTRUCTIONS,
    OUTPUT_MODELS,
    create_agent,
    preview_question,
    run_agent,
)
from agents.review import parse_agent_output, review_agent_output
from agents.targets import prepare_agent_target
from agents.tools import ReadOnlyTools
from core.models import (
    AgentReviewStatus,
    AgentRun,
    AgentRunStatus,
    Alert,
    Asset,
    AuditLog,
    Correlation,
    Evidence,
    Finding,
    Incident,
    Project,
    SecurityEvent,
)
from core.models.common import utc_now
from core.repositories.session import (
    ai_configuration,
    live_ai_client,
    session_redactor,
    session_repository,
)
from integrations.llm import INPUT_TOKEN_LIMIT, preview_prompt
from modules.alerts import AlertGroup, group_alerts
from modules.soc.event_store import EventStore
from ui.components import empty_state, evidence_ref, page_header, provenance_label
from ui.components.recorded_agents import render_recorded_agent_samples
from ui.validation import validation_message

_AGENT_LABELS = {
    "analyst": "Analyst",
    "investigator": "SOC Investigator",
    "reporter": "Reporter",
}
_TARGET_LABELS = {
    "finding": "Finding",
    "correlation": "Correlation",
    "alert_group": "Alert group",
    "incident": "Incident",
}
_AGENT_TARGETS = {
    "analyst": ("finding", "correlation"),
    "investigator": ("alert_group", "incident"),
    "reporter": ("finding", "correlation", "alert_group", "incident"),
}
page_header(
    "AI Agents",
    "Run optional analysis on redacted, project-scoped evidence; analyst review is required.",
    key="ai-agents",
)
mode = st.segmented_control(
    "Analysis mode", ["Live analysis", "Demo Mode"], default="Live analysis",
    key="agents-mode",
)
if mode == "Demo Mode":
    render_recorded_agent_samples()
    st.stop()

st.session_state.setdefault("ai.consent", False)
st.checkbox(
    "Send redacted evidence summaries to Groq",
    key="ai.consent",
    help="AI remains off until this session-level consent is enabled.",
)
configuration = ai_configuration()
client = None
if not st.session_state["ai.consent"]:
    st.info("AI is off. Enable consent above and configure a key and model names in Settings.")
elif not configuration.key_configured or not configuration.models_configured:
    st.error("AI unavailable: configure the Groq key and model names in Settings.")
else:
    client = live_ai_client()
    if client is None:
        st.error("AI unavailable. Check the consent and provider configuration.")

projects = session_repository(Project).list()
if not projects:
    empty_state("No project data is available. Load or import evidence before requesting analysis.")
    st.stop()
project_by_id = {project.id: project for project in projects}
project_id = st.selectbox(
    "Project", list(project_by_id),
    format_func=lambda key: project_by_id[key].name, key="agents-project",
)
project = project_by_id[project_id]
agent_type = st.selectbox(
    "Agent", list(_AGENT_LABELS),
    format_func=lambda value: _AGENT_LABELS[value], key="agents-agent",
)
target_kinds = _AGENT_TARGETS[agent_type]
target_kind = st.selectbox(
    "Target type", list(target_kinds),
    format_func=lambda value: _TARGET_LABELS[value], key="agents-target-kind",
)

assets = [
    asset for asset in session_repository(Asset).list() if asset.project_id == project_id
]
asset_ids = {asset.id for asset in assets}
findings = [
    finding for finding in session_repository(Finding).list()
    if finding.asset_id in asset_ids
]
finding_ids = {finding.id for finding in findings}
correlations = [
    item for item in session_repository(Correlation).list()
    if item.finding_id in finding_ids
]
alerts = [
    alert for alert in session_repository(Alert).list()
    if alert.asset_id in asset_ids
]
groups = group_alerts(alerts)
alert_ids = {alert.id for alert in alerts}
incidents = [
    incident for incident in session_repository(Incident).list()
    if incident.asset_id in asset_ids
    or bool(set(incident.alert_ids) & alert_ids)
    or bool(set(incident.finding_ids) & finding_ids)
]
targets: dict[str, list[Finding | Correlation | AlertGroup | Incident]] = {
    "finding": findings,
    "correlation": correlations,
    "alert_group": groups,
    "incident": incidents,
}
available_targets = targets[target_kind]
if not available_targets:
    empty_state(
        f"No {_TARGET_LABELS[target_kind].lower()} is available in this project. "
        "Import or create evidence first."
    )
    render_recorded_agent_samples()
    st.stop()


def _target_label(target: Finding | Correlation | AlertGroup | Incident) -> str:
    if isinstance(target, Finding):
        return f"{target.id} · {target.title}"
    if isinstance(target, Correlation):
        return f"{target.id} · {target.finding_id} · {target.state.value}"
    if isinstance(target, AlertGroup):
        return f"{target.id} · {target.src_ip} · {len(target.alert_ids)} alerts"
    return f"{target.id} · {target.title}"


target_by_id = {item.id: item for item in available_targets}
target_id = st.selectbox(
    "Target", list(target_by_id), format_func=lambda key: _target_label(target_by_id[key]),
    key="agents-target",
)
target = target_by_id[target_id]
event_frame = EventStore(
    session_repository(SecurityEvent)
).dataframe_for_project(project_id)
tools = ReadOnlyTools(
    asset_ids=asset_ids,
    findings=findings,
    alerts=alerts,
    correlations=correlations,
    evidence=[
        item for item in session_repository(Evidence).list()
        if item.id in {
            *[evidence_id for item in findings for evidence_id in item.evidence_ids],
            *[evidence_id for item in alerts for evidence_id in item.evidence_ids],
        }
    ],
    events=event_frame,
)
prepared = prepare_agent_target(target, tools)
output_type = OUTPUT_MODELS[agent_type]
preview = preview_prompt(
    redactor=session_redactor(),
    model=configuration.model_main,
    instruction=AGENT_INSTRUCTIONS[agent_type],
    question=preview_question(agent_type, prepared),
    evidence=list(prepared.evidence),
    output_type=output_type,
)
st.subheader("Redacted payload preview")
with st.expander("Inspect the exact redacted payload", expanded=False):
    st.json(preview.payload)
st.caption(
    f"Estimated input: {preview.input_tokens:,} / {INPUT_TOKEN_LIMIT:,} tokens. "
    f"Only {len(preview.evidence_ids):,} evidence summaries fit this request."
)
if not preview.evidence_ids:
    st.warning("No evidence summary fits this request; analysis cannot run.")
elif not preview.within_budget:
    st.warning("The prepared prompt exceeds the input-token limit.")

run_records = session_repository(AgentRun)
last_run = max(
    (item for item in run_records.list() if item.target_id == prepared.target_id),
    key=lambda item: (item.created_at, item.id),
    default=None,
)
calls_used = last_run.model_calls if last_run else 0
st.caption(f"Per-run budget: {max(0, 6 - calls_used)} of 6 model calls remain.")
can_run = bool(
    client is not None
    and st.session_state["ai.consent"] is True
    and preview.within_budget
    and preview.evidence_ids
)
if st.button("Run", type="primary", key="agents-run", disabled=not can_run):
    try:
        agent = create_agent(
            agent_type,
            client=client,
            model=configuration.model_main,
            runs=run_records,
            audits=session_repository(AuditLog),
        )
        outcome = run_agent(agent, target, prepared)
        if outcome.status == "completed":
            st.success("Analysis complete. Review the output before using it.")
        else:
            st.error(f"AI unavailable or output rejected: {', '.join(outcome.flags)}")
    except ValueError as exc:
        st.error(f"Analysis could not run: {validation_message(exc)}")

def _render_review_panel(run_records) -> None:
    completed = [
        item for item in run_records.list()
        if item.agent_type in _AGENT_LABELS
        and item.status == AgentRunStatus.COMPLETED
        and item.output
    ]
    if not completed:
        empty_state("No agent output is awaiting review.")
        return
    completed.sort(key=lambda item: (item.created_at, item.id), reverse=True)
    run_by_id = {item.id: item for item in completed}
    run_id = st.selectbox(
        "Agent output", list(run_by_id),
        format_func=lambda key: (
            f"{_AGENT_LABELS[run_by_id[key].agent_type]} · {run_by_id[key].target_id} · "
            f"{run_by_id[key].review_status.value}"
        ),
        key="agents-review-run",
    )
    run = run_by_id[run_id]
    provenance_label(
        "needs review" if run.review_status == AgentReviewStatus.PENDING
        else run.review_status.value,
        ai_generated=True,
        key=f"agent-{run.id.lower().replace('_', '-')}",
    )
    output = parse_agent_output(run, run.output or "")
    st.json(json.loads(output.model_dump_json()))
    if run.agent_type in {"analyst", "investigator"}:
        st.caption("Confidence is an analytic estimate, not a probability.")
    st.caption(
        f"Run {run.id} · {run.model_calls} calls · {max(0, 6 - run.model_calls)} remain "
        "in this run."
    )
    st.caption("Evidence references")
    for index, evidence_id in enumerate(run.evidence_ids):
        evidence_ref(
            evidence_id, key=f"agent-evidence-{run.id.lower()}-{index}"
        )
    if run.review_status != AgentReviewStatus.PENDING:
        st.caption(
            f"Reviewed {run.review_status.value} by {run.reviewed_by} at "
            f"{run.reviewed_at:%Y-%m-%d %H:%M UTC}. Note: {run.review_note}"
        )
        if run.review_status == AgentReviewStatus.REJECTED:
            st.warning("Rejected output is retained for audit and is excluded from reports.")
        elif run.review_status == AgentReviewStatus.EDITED and run.reviewed_output:
            st.subheader("Edited output")
            st.json(json.loads(run.reviewed_output))
    with st.form(f"agent-review-form-{run.id}"):
        reviewer = st.text_input("Analyst name *", value="analyst", key=f"reviewer-{run.id}")
        note = st.text_input("Review note *", key=f"review-note-{run.id}")
        edited = st.text_area(
            "Edited output JSON", value=run.reviewed_output or run.output or "",
            height=220, key=f"review-json-{run.id}",
        )
        buttons = st.container(horizontal=True)
        with buttons:
            accept = st.form_submit_button("Accept", key=f"accept-{run.id}")
            edit = st.form_submit_button("Edit", key=f"edit-{run.id}")
            reject = st.form_submit_button("Reject", key=f"reject-{run.id}")
        chosen = (
            AgentReviewStatus.ACCEPTED if accept else
            AgentReviewStatus.EDITED if edit else
            AgentReviewStatus.REJECTED if reject else None
        )
        if chosen is not None:
            try:
                review_agent_output(
                    run_id=run.id,
                    decision=chosen,
                    actor=reviewer,
                    note=note,
                    runs=run_records,
                    audits=session_repository(AuditLog),
                    edited_output=edited if chosen == AgentReviewStatus.EDITED else None,
                    reviewed_at=utc_now(),
                )
                st.success(f"Agent output {chosen.value}.")
                st.rerun()
            except ValueError as exc:
                st.error(validation_message(exc))


_render_review_panel(run_records)
st.divider()
render_recorded_agent_samples()
