"""Presentation helpers for evidence and tabular data."""

import re
from collections.abc import Mapping, Sequence
from typing import Any

import pandas as pd
import streamlit as st

from core.models import Severity
from ui.theme.tokens import SEVERITY_BADGE_COLORS

_EVIDENCE_ID = re.compile(r"^[A-Z][A-Z0-9]*-[0-9a-f]{8}$")
_CSS_KEY = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def severity_chip(severity: Severity) -> None:
    """Render a compact, text-labeled chip for a severity enum."""
    st.badge(severity.value.upper(), color=SEVERITY_BADGE_COLORS[severity])


def evidence_ref(evidence_id: str, *, key: str) -> None:
    """Render a stable evidence ID as an accessible monospaced inline pill."""
    if not _EVIDENCE_ID.fullmatch(evidence_id):
        raise ValueError("evidence_id must use PREFIX-<8 lowercase hex> format")
    if not _CSS_KEY.fullmatch(key):
        raise ValueError("key must contain lowercase letters, digits, and hyphens")
    with st.container(key=f"evidence-ref-{key}"):
        st.markdown(f"`{evidence_id}`")


def kpi_strip(items: Sequence[tuple[str, str]]) -> None:
    """Render metrics in one bordered strip separated by hairline dividers."""
    if not items:
        return
    with st.container(border=True):
        columns = st.columns(len(items), divider=True, vertical_alignment="center")
        for column, (label, value) in zip(columns, items, strict=True):
            with column:
                st.metric(label, value)


def data_table(
    frame: pd.DataFrame,
    *,
    alt: str,
    column_config: Mapping[str, Any] | None = None,
    id_column: str | None = "id",
    key: str | None = None,
) -> None:
    """Render a full-width table with an optional pinned, monospaced ID column."""
    if not alt.strip():
        raise ValueError("alt must describe the purpose of the table")
    configured_columns = dict(column_config or {})
    display_frame: pd.DataFrame | pd.io.formats.style.Styler = frame
    if id_column is not None and id_column in frame.columns:
        configured_columns[id_column] = st.column_config.TextColumn(
            label="ID",
            width="small",
            help="Stable record identifier",
            pinned=True,
        )
        display_frame = frame.style.set_properties(
            subset=[id_column],
            **{"font-family": "IBM Plex Mono, ui-monospace, monospace"},
        )
    st.dataframe(
        display_frame,
        column_config=configured_columns,
        hide_index=True,
        alt=alt,
        key=key,
    )
