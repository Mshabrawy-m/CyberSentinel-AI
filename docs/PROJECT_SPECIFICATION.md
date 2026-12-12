# Project Specification

## Purpose

CyberSentinel AI turns authorized penetration test reports and security logs into traceable findings, alerts, incident investigations, defensive recommendations, and reports. Deterministic parsers, risk calculations, and detection rules form the working core; AI assists analysts when configured.

## Goals

- Import supported assessment results and normalized SOC events.
- Prioritize vulnerabilities and detect suspicious activity with explainable rules.
- Link conclusions to assets, source records, event IDs, and evidence IDs.
- Correlate assessment findings with bound log evidence and show uncertainty clearly.
- Support analyst review and export of PDF, CSV, and JSON reports.
- Keep useful workflows available with no LLM key; label recorded demo outputs.

## Twelve modules

1. **Authentication & Workspace:** passcode gate and per-session workspace for the demo; no user accounts or multi-tenancy in MVP.
2. **Security Dashboard:** posture summary, findings, alerts, incidents, and trends.
3. **Asset Management:** projects, assets, criticality, authorized scope, and tester IPs.
4. **Pentest Import Engine:** Nmap XML, ZAP JSON/XML, and mapped generic CSV/JSON.
5. **Vulnerability Management:** normalized findings, severity, CVSS, priority, and lifecycle.
6. **SOC Log Analyzer:** supported log ingestion, field mapping, validation, and normalization.
7. **Threat Detection Engine:** deterministic YAML rules that emit evidence-linked alerts.
8. **Alert & Incident Management:** triage, grouping, incident lifecycle, timeline, and notes.
9. **MITRE ATT&CK Intelligence:** technique mapping, search, and basic coverage.
10. **Red-to-Blue Intelligence:** evidence-based correlation across findings, assets, events, and alerts, with transparent scores and states.
11. **Agentic AI Center:** three core agents (Analyst, SOC Investigator, Reporter) using controlled tools; useful without a provider.
12. **Reporting & Audit Center:** traceable exports and audit history.

## MVP and stretch

MVP means the end-to-end workflow works on Streamlit Community Cloud Free: create a project and authorized asset, import findings and logs, inspect prioritized vulnerabilities, run deterministic detections, review alerts, perform basic correlation, and export a report. Basic MITRE mapping, incident handling, and three essential agents are included. Project data is session-scoped with Project Bundle export/import; an API key is optional.

Stretch includes advanced analytics and coverage, expanded rules and correlation, seven separately specialized agents (only after Gate E), optional NVD enrichment and bundled KEV bonus, configurable durable database integrations, and professional/advanced reporting. Stretch work follows successful MVP gates.

## Boundaries and platform budget

The app analyzes imported authorized evidence. It does not run scanners or exploits, deliver payloads, capture packets, perform autonomous response, or scan arbitrary public targets. Uploaded content is untrusted data: validate format and content, parse XML with `defusedxml`, never execute it, and redact sensitive material before any LLM use. Conclusions require evidence IDs; confirmed exploitation always requires direct evidence and analyst approval. Tester IP activity is excluded from attack scoring. Scores are heuristics, not probabilities.

Design for Streamlit Community Cloud Free: uploads at most 20 MB; process bounded datasets (including the 100,000-row log ceiling) in batches; keep synchronous work within about 60 seconds and memory around 800 MB; use no background workers, exposed ports, scanners, or durable local filesystem. Persistence for the MVP is session state plus a downloadable/importable Project Bundle. Treat these as design limits to verify in P0-5.
