"""Display validated recorded agent samples without invoking live AI."""

from pathlib import Path

import streamlit as st

from agents.recorded import RECORDED_DEMO_PATH, load_recorded_demo
from ui.components.data_display import evidence_ref
from ui.components.page_parts import empty_state


def render_recorded_agent_samples(path: Path | None = None) -> None:
    st.subheader("Recorded demo mode")
    try:
        bundle = load_recorded_demo(path or RECORDED_DEMO_PATH)
    except ValueError as exc:
        st.error(f"Recorded demo could not be loaded: {exc}")
        return
    if bundle is None:
        empty_state("No recorded sample yet. Live AI is not simulated in Demo Mode.")
        return

    st.caption(bundle.label)
    st.caption(f"{bundle.dataset} · recorded {bundle.recorded_at:%Y-%m-%d %H:%M UTC}")
    st.caption(
        f"Models: {bundle.model_names.main} / {bundle.model_names.fast} · "
        f"commit {bundle.app_commit} · tokens in/out "
        f"{bundle.token_totals.input_tokens:,}/{bundle.token_totals.output_tokens:,}"
    )
    for item in bundle.outputs:
        with st.expander(f"{item.agent_type.capitalize()} · {item.target_id}"):
            if item.status == "rejected":
                st.error(f"Rejected output: {item.rejection_reason}")
            else:
                st.caption("Evidence-ID guard passed.")
            st.json(item.output)
            st.caption("Evidence references")
            for index, evidence_id in enumerate(item.evidence_ids):
                evidence_ref(evidence_id, key=f"recorded-{item.agent_type}-{index}")
