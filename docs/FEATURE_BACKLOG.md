# Feature Backlog

Every entry is scoped to its module and implementation phase. MVP is the required Cloud workflow; stretch follows MVP gates. Phase numbers refer to the 35-day plan in `docs/STATUS.md` and Addendum §14.

| Module | Feature | Scope | Phase |
|---|---|---|---|
| 1. Authentication & Workspace | Passcode gate; per-session workspace | MVP | 4 |
| 1. Authentication & Workspace | User accounts, multi-tenancy | STRETCH | 4+ |
| 2. Security Dashboard | Project posture summary, findings/alerts/incidents, basic trends | MVP | 3, 6, 9 |
| 2. Security Dashboard | Advanced analytics and configurable dashboards | STRETCH | 13+ |
| 3. Asset Management | Project CRUD; asset CRUD, criticality, authorized scope, tester IPs | MVP | 4 |
| 3. Asset Management | Multi-user workspace administration | STRETCH | 4+ |
| 4. Pentest Import Engine | Nmap XML exposure findings; ZAP traditional JSON and XML | MVP | 5 |
| 4. Pentest Import Engine | Generic CSV/JSON field mapping; deduplication; safe XML and malformed-input handling | MVP | 5 |
| 4. Pentest Import Engine | Additional report formats and live scanner integration | STRETCH / out of Cloud scope | 5+ |
| 5. Vulnerability Management | Finding normalization; CVE extraction; CVSS 3.1 scoring and severity bands | MVP | 6 |
| 5. Vulnerability Management | Criticality-adjusted priority breakdown; lifecycle and audit trail | MVP | 6, 9 |
| 5. Vulnerability Management | CVSS 4 recomputation; optional live NVD enrichment and KEV bonus | STRETCH | 6+ |
| 6. SOC Log Analyzer | CLF text, mapped CSV, JSON/NDJSON, and Linux auth.log import | MVP | 7 |
| 6. SOC Log Analyzer | UTC normalization, invalid-row report, asset binding, tester-IP tagging, bounded batches and deduplication | MVP | 7 |
| 6. SOC Log Analyzer | Additional log formats and real-time ingestion | STRETCH / real-time out of Cloud scope | 7+ |
| 7. Threat Detection Engine | YAML schema/loader and configurable threshold/window/group rules | MVP | 8 |
| 7. Threat Detection Engine | Initial deterministic rules R001–R012; reproducible evidence-linked alerts | MVP | 8 |
| 7. Threat Detection Engine | Expanded rules, anomaly detection | STRETCH (anomaly work after evaluation) | 8+ |
| 8. Alert & Incident Management | Alert severity/triage and grouping; incident lifecycle, timeline, notes | MVP | 9 |
| 8. Alert & Incident Management | Audit logging of analyst actions and state changes | MVP | 9 |
| 8. Alert & Incident Management | Automated incident response | Out of scope | — |
| 9. MITRE ATT&CK Intelligence | Bundled subset, finding/alert technique mapping, basic coverage, search | MVP | 10 |
| 9. MITRE ATT&CK Intelligence | Full catalog, expanded mapping and coverage analysis | STRETCH | 10+ |
| 10. Red-to-Blue Intelligence | Asset-bound deterministic heuristic score; known/unknown/not-proven, component breakdown, evidence IDs | MVP | 11 |
| 10. Red-to-Blue Intelligence | 12-scenario evaluation matrix; analyst-approved confirmed state with direct evidence | MVP | 11 |
| 10. Red-to-Blue Intelligence | Expanded correlation sources and advanced scoring | STRETCH | 11+ |
| 11. Agentic AI Center | Redaction, provider boundary, controlled tools/limits, evidence guard and human review | MVP | 12 |
| 11. Agentic AI Center | Analyst, SOC Investigator, Reporter; labeled recorded Demo Mode; deterministic no-key operation | MVP | 12 |
| 11. Agentic AI Center | Split into seven specialized agents after Gate E | STRETCH | 12+ |
| 12. Reporting & Audit Center | Traceable PDF, CSV, JSON exports and audit history | MVP | 9, 13 |
| 12. Reporting & Audit Center | Professional reports and advanced analytics | STRETCH | 13+ |
| Cross-module platform | Session-only storage and Project Bundle import/export | MVP | 4 |
| Cross-module platform | InMemoryRepository; local SQLite repository option | MVP / local development | 2, 4 |
| Cross-module platform | Durable hosted database (for example, Supabase) | STRETCH | 2+ |
