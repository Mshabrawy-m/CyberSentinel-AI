import streamlit as st

from core.models import AgentRun
from core.repositories.session import session_repository
from modules.reports.ai_sections import report_ai_sections
from ui.components import empty_state, page_header

page_header(
    "Reports",
    "Prepare traceable exports from deterministic project evidence.",
    key="reports",
)
st.caption("Full report export is not available yet. AI sections are included only after review.")
sections = report_ai_sections(session_repository(AgentRun).list())
if not sections:
    empty_state(
        "No accepted or edited AI section is available for report inclusion. "
        "Review an agent output first."
    )
else:
    st.subheader("Human-reviewed AI sections")
    for section in sections:
        with st.expander(f"{section.agent_type.capitalize()} · {section.target_id}"):
            st.json(section.output)
