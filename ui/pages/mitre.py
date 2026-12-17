"""Browse imported evidence mapped to the bundled ATT&CK subset."""

import pandas as pd
import streamlit as st

from core.models import Alert, Finding
from core.repositories.session import session_repository
from modules.mitre.service import load_mitre_service
from ui.components import data_table, empty_state, evidence_ref, kpi_strip, page_header

page_header(
    "MITRE",
    "Map findings and alerts to ATT&CK techniques.",
    key="mitre",
)
service = load_mitre_service()
findings = session_repository(Finding).list()
alerts = session_repository(Alert).list()
matrix = service.coverage_matrix(findings, alerts)

kpi_strip(
    [
        ("Covered", f"{matrix.covered:,}"),
        ("Not covered", f"{matrix.not_covered:,}"),
        ("Not applicable", f"{matrix.not_applicable:,}"),
    ]
)
st.caption("Coverage reflects imported rules and sources only.")

search = st.text_input(
    "Search by technique ID, name, or tactic",
    key="mitre-search",
    placeholder="For example: SQL injection, Initial Access, or T1190",
)
matching = service.search(search)
tactic_names = {tactic.id: tactic.name for tactic in service.subset.tactics}
tactic_options = ["All tactics", *sorted(tactic_names.values(), key=str.casefold)]
selected_tactic = st.selectbox("Tactic", tactic_options, key="mitre-tactic-filter")
if selected_tactic != "All tactics":
    matching = tuple(
        technique
        for technique in matching
        if any(tactic_names[tactic_id] == selected_tactic for tactic_id in technique.tactics)
    )

rows_by_id = {row.technique.id: row for row in matrix.rows}
st.subheader("Technique coverage")
if not matching:
    empty_state(
        "No ATT&CK techniques match this search. Clear the search or choose another tactic."
    )
else:
    grouped_rows = []
    for technique in matching:
        row = rows_by_id[technique.id]
        tactics = sorted(tactic_names[tactic_id] for tactic_id in technique.tactics)
        grouped_rows.append(
            {
                "tactic": ", ".join(tactics),
                "id": technique.id,
                "technique": technique.name,
                "rules": ", ".join(row.rule_ids) or "—",
                "findings": len(row.finding_ids),
                "alerts": len(row.alert_ids),
                "coverage": row.status,
            }
        )
    data_table(
        pd.DataFrame(grouped_rows),
        alt="ATT&CK techniques grouped by tactic with imported evidence coverage",
        key="mitre-coverage-table",
    )

    technique_ids = [technique.id for technique in matching]
    selected_id = st.selectbox(
        "Technique detail",
        technique_ids,
        format_func=lambda technique_id: (
            f"{technique_id} · {service.techniques[technique_id].name}"
        ),
        key="mitre-technique-detail",
    )
    technique = service.techniques[selected_id]
    row = rows_by_id[selected_id]
    st.subheader(f"{technique.id} · {technique.name}")
    st.text(technique.description or "No description is available in this subset.")
    st.link_button("Open MITRE technique", str(technique.url))
    st.caption(f"Tactics: {', '.join(tactic_names[item] for item in technique.tactics) or 'None'}")

    mapped_rules = [rule for rule in service.rules_by_technique[selected_id]]
    if mapped_rules:
        st.markdown("**Mapped rules**")
        for rule in mapped_rules:
            st.caption(f"{rule.id} v{rule.version} · {rule.name}")
    else:
        empty_state("No loaded detection rule maps to this technique.")

    related_findings = [item for item in findings if item.id in row.finding_ids]
    related_alerts = [item for item in alerts if item.id in row.alert_ids]
    st.markdown("**Related imported evidence**")
    if not related_findings and not related_alerts:
        empty_state("No imported findings or alerts map to this technique yet.")
    for index, finding in enumerate(related_findings):
        st.caption(f"Finding {finding.id} · {finding.title}")
        for evidence_index, evidence_id in enumerate(finding.evidence_ids):
            evidence_ref(
                evidence_id,
                key=f"mitre-finding-{index}-evidence-{evidence_index}",
            )
    for index, alert in enumerate(related_alerts):
        st.caption(f"Alert {alert.id} · {alert.rule_id} · {alert.severity.value}")
        for evidence_index, evidence_id in enumerate(alert.evidence_ids):
            evidence_ref(
                evidence_id,
                key=f"mitre-alert-{index}-evidence-{evidence_index}",
            )

if not findings and not alerts:
    empty_state(
        "No techniques are mapped. Run detections or import findings, then review "
        "their ATT&CK mappings."
    )
