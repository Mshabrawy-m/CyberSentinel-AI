"""Development-only gallery of UI components with labeled placeholder values."""

import pandas as pd
import streamlit as st

from core.models import CorrelationState, Severity
from ui.components import (
    data_table,
    empty_state,
    evidence_ref,
    kpi_strip,
    page_header,
    provenance_label,
    severity_chip,
)
from ui.theme.styles import load_styles

st.set_page_config(layout="wide")
load_styles()

st.title("UI component gallery")
st.caption("Every value below is a labeled placeholder for visual review only.")

st.subheader("Page header and empty state")
page_header(
    "Placeholder page title",
    "This sentence describes the question the page will answer.",
    action_label="Action unavailable in gallery",
    key="gallery-header",
)
empty_state("Placeholder empty state: import a supported file to continue.")

st.subheader("Severity and correlation states")
with st.container(horizontal=True, gap="small"):
    for severity in Severity:
        severity_chip(severity)
with st.container(horizontal=True, gap="small"):
    correlation_badge_colors = {
        CorrelationState.NO_RELATED_EVIDENCE: "gray",
        CorrelationState.POTENTIALLY_RELATED: "yellow",
        CorrelationState.CORROBORATED: "orange",
        CorrelationState.CONFIRMED: "red",
    }
    for state, color in correlation_badge_colors.items():
        st.badge(state.value.replace("_", " "), color=color)

st.subheader("Evidence reference")
st.caption("Placeholder evidence identifier")
evidence_ref("EV-1a2b3c4d", key="gallery")

st.subheader("KPI strip")
kpi_strip(
    (
        ("Projects · placeholder", "00"),
        ("Findings · placeholder", "00"),
        ("Alerts · placeholder", "00"),
    )
)

st.subheader("Provenance labels")
st.caption("Examples only; these are not output records.")
provenance_label(
    "rule R004 v1",
    ai_generated=False,
    key="gallery-rule",
)
provenance_label(
    "needs review",
    ai_generated=True,
    key="gallery-ai",
)

st.subheader("Data table")
st.caption("PLACEHOLDER ROW · not a real finding")
placeholder_frame = pd.DataFrame(
    {
        "id": ["FND-1a2b3c4d"],
        "title": ["PLACEHOLDER only"],
        "status": ["not real data"],
    }
)
data_table(
    placeholder_frame,
    alt="Placeholder row showing the data table layout",
    column_config={
        "title": st.column_config.TextColumn("Title"),
        "status": st.column_config.TextColumn("Status"),
    },
)
