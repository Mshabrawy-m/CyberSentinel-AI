"""Read-only audit history with filtered, spreadsheet-safe export."""

from datetime import datetime, time, timedelta, timezone

import pandas as pd
import streamlit as st

from core.models import AuditLog
from core.repositories.session import session_repository
from modules.audit import audit_csv
from ui.components import data_table, empty_state, page_header

page_header(
    "Audit Log",
    "Review who changed project records and when those actions occurred.",
    key="audit-log",
)
entries = session_repository(AuditLog).list()
if not entries:
    empty_state("No audit entries exist. Create a project or import evidence to start the record.")
    st.stop()

actors = ["All", *sorted({entry.actor for entry in entries})]
actions = ["All", *sorted({entry.action for entry in entries})]
first_filter, second_filter, third_filter = st.columns(3)
with first_filter:
    actor_filter = st.selectbox("Actor", actors, key="audit-actor-filter")
with second_filter:
    action_filter = st.selectbox("Action", actions, key="audit-action-filter")
with third_filter:
    entity_filter = st.text_input("Entity ID", key="audit-entity-filter").strip()
min_date = min(entry.timestamp.astimezone(timezone.utc).date() for entry in entries)
max_date = max(entry.timestamp.astimezone(timezone.utc).date() for entry in entries)
date_range = st.date_input(
    "UTC date range",
    value=(min_date, max_date),
    min_value=min_date,
    max_value=max_date,
    key="audit-date-filter",
)
if isinstance(date_range, tuple) and len(date_range) == 2:
    start_date, end_date = date_range
else:
    start_date = end_date = date_range
start = datetime.combine(start_date, time.min, tzinfo=timezone.utc)
end = datetime.combine(end_date + timedelta(days=1), time.min, tzinfo=timezone.utc)
filtered = [
    entry for entry in entries
    if (actor_filter == "All" or entry.actor == actor_filter)
    and (action_filter == "All" or entry.action == action_filter)
    and (not entity_filter or entity_filter.casefold() in (entry.entity_id or "").casefold())
    and start <= entry.timestamp.astimezone(timezone.utc) < end
]
filtered.sort(key=lambda item: (item.timestamp, item.id), reverse=True)
st.caption(f"{len(filtered):,} of {len(entries):,} audit records")
if filtered:
    data_table(
        pd.DataFrame(
            [
                {
                    "timestamp UTC": entry.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    "actor": entry.actor,
                    "action": entry.action,
                    "entity ID": entry.entity_id or "—",
                    "integrity": entry.integrity_status,
                    "details": "; ".join(
                        f"{key}: {value}" for key, value in sorted(entry.details.items())
                    ),
                }
                for entry in filtered
            ]
        ),
        alt="Audit history filtered by actor, action, entity, and date",
        key="audit-log-table",
    )
    if any(entry.imported and not entry.verified for entry in filtered):
        st.caption(
            "Imported - unverified entries came from a bundle; "
            "its hash does not prove authenticity."
        )
    st.download_button(
        "Export filtered audit CSV",
        data=audit_csv(filtered),
        file_name="audit-log.csv",
        mime="text/csv",
        key="audit-csv-export",
    )
else:
    empty_state("No audit entries match these filters. Adjust the actor, action, entity, or date.")
st.caption("Audit records are read-only in this view.")
