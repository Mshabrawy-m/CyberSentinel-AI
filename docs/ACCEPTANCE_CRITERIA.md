# Acceptance Criteria

Each check uses representative fixtures and must pass deterministically. Security conclusions retain source references and evidence IDs.

| Module | Input | Expected output | Test |
|---|---|---|---|
| 1. Authentication & Workspace | Correct/incorrect passcode; two independent sessions | Correct code opens a session workspace; incorrect code is denied; session data is isolated | AppTest verifies allow/deny and that a second session cannot see the first session's project |
| 2. Security Dashboard | Project containing known assets, findings, alerts, incidents | Counts and displayed summaries match the underlying records; empty project has an honest empty state | Fixture with 2 findings, 3 alerts, 1 incident yields exact counts; empty fixture shows zero and no invented data |
| 3. Asset Management | Project and asset fields including criticality, scope, tester IPs | Saved records retain fields and bind to the correct project | Create/read/update test round-trips fields; reject missing required IDs/names |
| 4. Pentest Import Engine | Valid Nmap XML, ZAP JSON/XML, mapped CSV/JSON; malformed/hostile XML | Normalized, deduplicated findings/exposures with source/evidence references; invalid input reported safely | Fixtures assert expected record counts and stable IDs; XML DTD/entity input is rejected; duplicate key collapses to one |
| 5. Vulnerability Management | Finding with CVE/CVSS, ZAP risk only, asset criticality | Correct CVE extraction, CVSS 3.1 score/band, priority breakdown, and lifecycle state | FIRST reference vectors match exactly; risk-map and multiplier fixtures yield expected scores; lifecycle transitions are audit-recorded |
| 6. SOC Log Analyzer | CLF, mapped CSV, JSON/NDJSON, auth.log with timestamps and asset binding | Normalized UTC events, original timestamp/timezone flag, invalid-line report, tester-IP tag, stable IDs | Fixture asserts exact valid/invalid counts and fields; duplicate event collapses; tester events are tagged; configured row/line limits are enforced |
| 7. Threat Detection Engine | Normalized event fixtures and YAML rule thresholds | Deterministic alerts containing rule/version, matched event IDs, window, and severity | Each R001–R012 fixture triggers expected rule; below-threshold fixture does not; replay yields identical IDs/results |
| 8. Alert & Incident Management | Alerts and analyst triage/grouping actions | Grouped alerts, valid incident lifecycle, ordered timeline, notes, audit entries | Fixture asserts group membership and timeline order; invalid transition is rejected; each action produces an audit record |
| 9. MITRE ATT&CK Intelligence | Finding/alert evidence and technique subset | Valid technique links, searchable names/IDs, basic coverage counts | Known mappings return expected technique IDs; unknown IDs are rejected; coverage equals a hand-counted fixture |
| 10. Red-to-Blue Intelligence | Finding, bound asset logs/alerts, time window, tester IP set | Score breakdown and state plus known/unknown/not-proven and evidence IDs | 12 scenario fixtures cover related, unrelated, wrong-asset/time, tester-only, partial, multi-source, weak, injected, and empty evidence; confirmed state requires direct indicator and analyst approval audit record |
| 11. Agentic AI Center | Evidence bundle with and without provider key; malicious instructions embedded in logs | Redacted, bounded analysis tied to supplied evidence IDs; explicit insufficient-evidence state; labeled recorded demo when selected | No-key workflow completes deterministically; injection fixture cannot change tool policy; hallucinated IDs are rejected; secret/raw sensitive values absent from prompt payload |
| 12. Reporting & Audit Center | Project with findings, alerts, incidents, and audit actions | PDF/CSV/JSON exports contain matching records and traceable IDs; audit history records actor/action/time | Export fixture parses each format and compares counts/IDs with source; audit action creates one timestamped entry |

## Cross-module MVP workflow

Given one project and authorized asset, importing a supported pentest report and logs, running rules, reviewing an alert, correlating evidence, and exporting a report produces traceable records end-to-end. The same workflow remains usable with no AI key. A fixture integration test verifies record counts, evidence links, and exported IDs at every handoff.
