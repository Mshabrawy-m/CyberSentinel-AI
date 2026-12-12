# CyberSentinel AI — Blueprint Addendum v2.1
**Overrides Blueprint v2.0 wherever they conflict.** Target: Streamlit Community Cloud **Free**. Re-verify every "(verify)" item against current Streamlit/Groq docs on Day 1 and record results in `docs/ADR-001-platform-limits.md`.

---
## 1. Streamlit Free design budget (applies to every feature)

| Constraint | Design rule |
|---|---|
| Limited RAM (current allocation unknown; design for ≤ 800 MB peak as an internal target) (amended per ADR-001) | Upload cap 20 MB (`server.maxUploadSize = 20`), max 100k log rows/session, `usecols` + `category` dtypes, chunked reads, no raw copies in `session_state`, "Clear session data" button; measure deployed peak memory before accepting the budget |
| App sleeps when idle; restarts lose all local state | No durable local storage. Use **Project Bundle** export/import (§3). Show a warning banner "Data is not saved on the server" |
| No background workers | All work is synchronous inside a rerun, wrapped in `st.status` with progress; any single operation must finish in ≤ ~60 s or be rejected with a clear message |
| Cold start | Lazy imports; `st.cache_resource` for MITRE/rules; `st.cache_data(max_entries=…, ttl=…)` for derived tables |
| App privacy inherits GitHub repository visibility; one private app per account, with email-invited viewers (amended per ADR-001) | Passcode gate (§4) + "do not upload real client data" banner |
| Shared CPU | No kaleido/Chrome, no WeasyPrint, no system packages (`packages.txt` unused), pure-Python wheels only |
| Python version | Select 3.12 in Advanced settings; pin all deps |

**Continuous deployment rule:** deploy an empty skeleton on **Day 3** and redeploy at every gate. Memory/dependency problems must surface early, not on Day 34.

---
## 2. Scope decisions (resolves contradictions)

1. **Agents:** core = **3 agents** (A. *Analyst* = Pentest + Vulnerability, B. *SOC Investigator* = SOC + Threat Intel + Incident, C. *Reporter* = Response Advisor + Report). All share one `BaseAgent`. Splitting into the original 7 is a **stretch goal**, started only after Gate E passes (§14). The 7 roles remain documented as prompt profiles.
2. **Module 1 (Auth & Workspace)** is re-scoped to: passcode gate + per-session workspace. No user accounts/multi-tenancy.
3. **Persistence:** session-only + Project Bundle. SQLAlchemy/PostgreSQL/Supabase are **removed from the MVP**; a `Repository` interface is kept with `InMemoryRepository` (cloud) and optional `SQLiteRepository` (local dev). `SupabaseRepository` = stretch.
4. **Nmap findings** are *exposure findings* (open port/service), not vulnerabilities, unless NSE script output (e.g. vulners) yields CVEs. Labeled accordingly in UI and reports.
5. **Sigma:** no pySigma dependency. Use our own Sigma-inspired YAML (§7).

---
## 3. Persistence: Project Bundle
- Single JSON file `project_<id>.csbundle.json`: `{schema_version, created_at, app_version, project, assets, findings, events(optional, capped), alerts, incidents, correlations, agent_runs, audit, sha256}`.
- Export button always visible; import validates with Pydantic, checks `schema_version` + hash, rejects oversize.
- Events can be excluded from the bundle (default) and re-imported from original logs; alerts keep `event_ref` + `source_file_hash` so evidence stays traceable.
- Test: export → restart session → import → all counts/IDs identical.

---
## 4. Access control and data privacy
- **Gate:** `st.secrets["APP_PASSCODE"]` compared with `hmac.compare_digest`; rate-limit attempts per session.
- **Banner:** "Use synthetic/sanitized data only on this public deployment."
- **LLM consent:** AI features are off by default; enabling requires a checkbox "Send redacted evidence summaries to Groq".
- **Redaction before any LLM call** (`core/redaction.py`): consistent pseudonyms (`IP_1`, `HOST_1`, `USER_1`), mask emails, tokens, `Authorization`/cookie values, password params; send **summaries + evidence IDs**, never raw log files. Reverse-map only in the UI.
- Audit records store hashes/IDs, not raw content.

---
## 5. Parsers (decisions)

**Pentest**
- **Nmap:** XML only (`nmaprun/host/address/ports/port/state/service/script`).
- **ZAP:** JSON (traditional-json: `site[].alerts[]`) and XML (`OWASPZAPReport`). HTML not supported. Fields: pluginid, alert name, riskcode, confidence, cweid, wascid, instances (uri, method, param, attack, evidence), solution, reference.
- **Generic:** CSV/JSON with a user field-mapping step.
- **XML safety:** `defusedxml` only (`forbid_dtd=True`, no entities, no external refs), size/element-count caps, never `xml.etree` directly on input.
- **Dedup key:** `sha256(source|asset|plugin_or_cwe|uri|method|param)`.

**Logs (supported formats)**
1. Apache/Nginx **Combined Log Format** (text) — required for the demo.
2. CSV (user field mapping). 3. JSON / NDJSON. 4. Linux `auth.log`/sshd (failed/accepted password, invalid user).

Safe CLF regex (anchored, line cap 8192 chars, compiled once; non-matching lines go to an *invalid rows* report with line numbers):
```
^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<uri>\S+)(?: (?P<proto>[^"]*))?" (?P<status>\d{3}) (?P<size>\d+|-)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?$
```
timestamp format `%d/%b/%Y:%H:%M:%S %z`.

**Normalization rules**
- All timestamps → UTC; keep `original_ts` and `tz_assumed` flag. Naive timestamps use the project's configured timezone (default UTC) and are flagged.
- **Asset binding:** every log import is bound by the user to one asset (log source → asset). Web logs rarely contain destination IPs, so this is the asset-matching anchor.
- **Tester IPs:** each project defines `tester_ips` (authorized scanner sources). Events from these IPs are tagged `assessment_activity`, **excluded from attack scoring**, and shown separately. (A ZAP scan against the lab will otherwise look like an attack.)
- Event dedup key: `sha256(ts|src_ip|method|uri|status|raw_line_hash)`.
- Stable IDs: `PREFIX-<first 8 of content hash>` (reproducible replay); display sequence numbers separately.

---
## 6. Vulnerability and risk engine (deterministic)

- **CVE:** extracted only by regex `CVE-\d{4}-\d{4,}` from imported evidence. No live NVD dependency; optional NVD enrichment (timeout 5 s, cached, off by default).
- **CVSS:** implement the **v3.1 base-score calculator** in-house (unit-tested against FIRST reference vectors). v4.0 vectors/scores are *parsed and displayed as provided*, not recomputed. Severity bands: None 0.0, Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0–10.0.
- **ZAP risk map** (when no CVSS): High=75, Medium=50, Low=25, Informational=5 (base 0–100).
- **Priority score** = `min(100, base × criticality_multiplier + bonuses)`; multipliers Low 0.8 / Medium 1.0 / High 1.2 / Critical 1.4. Bonus +10 if CVE in an optional bundled CISA KEV snapshot (stretch). The UI shows the full breakdown for each finding.
- Lifecycle: `open → in_review → remediated → accepted_risk → false_positive` (audit-logged).

---
## 7. Detection rules (initial set, deterministic, YAML)

| ID | Rule | Default threshold | Severity | ATT&CK |
|---|---|---|---|---|
| R001 | Failed login burst | ≥5 fails, same src, 2 min (≥20 / 5 min = high) | medium/high | T1110 |
| R002 | Password spraying | ≥10 distinct users failed, same src, 10 min | high | T1110.003 |
| R003 | Brute force then success | ≥5 fails then success, same src+user, 10 min | high | T1110, T1078 |
| R004 | SQLi indicators in HTTP | ≥1 match (medium); ≥3 / 5 min same src (high) | medium/high | T1190 |
| R005 | Error burst after suspicious requests | ≥5 HTTP 5xx, same URI, 2 min | medium | T1190 |
| R006 | Port-scan pattern (firewall/CSV logs) | ≥15 distinct dest ports, same src, 1 min | medium | T1046 |
| R007 | Directory enumeration | ≥30 HTTP 404, same src, 1 min | medium | T1595.003 |
| R008 | Scanner user-agent | UA contains sqlmap/nikto/nmap/zaproxy/dirbuster | low | T1595.002 |
| R009 | Path traversal / LFI | `../`, `%2e%2e`, `/etc/passwd` after decode | medium | T1190 |
| R010 | XSS indicators | `<script`, `onerror=`, `javascript:` after decode | medium | T1190 |
| R011 | Admin access off-hours | success on admin path outside configured hours | low | T1078 |
| R012 | IOC match | src IP in user-supplied IOC list | medium | — |

Rules: URL-decode up to 2 passes before matching; every threshold lives in YAML so tests can vary it; every alert stores `rule_id`, `rule_version`, matched `event_ids`, and the window.

```yaml
id: R004
name: SQL injection indicators in HTTP requests
version: 1
logsource: {category: webserver}
detection:
  selection:
    field: [uri, query]
    decode: 2
    regex_any:
      - '(?i)union\s+select'
      - "(?i)'\\s*or\\s*'?1'?\\s*=\\s*'?1"
      - '(?i)information_schema'
      - '(?i)sleep\s*\('
      - '(?i)(--|#)\s*$'
  threshold: {count: 3, window: 5m, group_by: [src_ip], severity_if_met: high}
  severity: medium
attack: [T1190]
false_positives: ["Security scanners from tester_ips (tagged, not scored)"]
```
Anomaly detection remains out of scope until the rule engine passes evaluation (§12).

---
## 8. MITRE ATT&CK
- A local script `tools/build_mitre_subset.py` (run on a dev machine, **not** in Cloud) reads the official enterprise-attack STIX and writes `data/mitre/attack_subset.json` (id, name, tactics, short description, URL, plus `attack_version` and source URL), target < 1 MB. Commit the output only.
- Loaded via `st.cache_resource`. Mappings exist only through rule metadata (`attack:`) and a small reviewed vulnerability-class table (e.g. SQLi → T1190). Coverage matrix = techniques mapped by *loaded rules* vs. techniques relevant to imported findings; the report states "coverage reflects imported rules and sources only".

---
## 9. Red-to-Blue scoring model (transparent, heuristic — not a probability)

**Gate (required):** the log source is bound to the finding's asset. If it fails → `No Related Evidence`.
Events from `tester_ips` are excluded from all scoring.

| Component | Max | Points |
|---|---|---|
| Time | 20 | events inside analysis window (default scan date ±7 d) = 10; ≥3 events in one 5-min burst = +10 |
| Indicators | 25 | same src IP across ≥2 events = 10; src IP also in an alert = +5; request path/param matches the finding's URI/param = +10 |
| Pattern | 25 | event class matches vuln class (e.g. SQLi rule ↔ SQLi finding) = 15; ≥3 matching events = +5; probe→error→success-like sequence = +5 |
| Independent sources | 20 | distinct log sources: 1 = 5, 2 = 12, ≥3 = 20 |
| Penalty | −20 | only a single generic error/event, or only weak indicators |

**States** (thresholds in `config/correlation.yaml`):
- `< 20` → No Related Evidence
- `20–49` → Potentially Related
- `50–79` **and** ≥2 independent sources → Corroborated Activity (pending confirmation)
- `Confirmed Exploitation` is **never auto-assigned**: it requires score ≥ 80, a direct indicator (e.g. successful response to an injected request followed by data-access/auth success from the same IP), **and** analyst approval recorded in the audit log.

Every result lists: *known*, *unknown*, *not proven*, evidence IDs, and the per-component breakdown. Fixture matrix (≥12 scenarios): vuln+attack, vuln-only, attack-only, scanner-noise-only, wrong asset, wrong time, spraying, partial IP overlap, multi-source, single generic 500, injection-in-logs, empty logs.

---
## 10. AI layer (Groq on the free tier)
- Model names come from secrets (`GROQ_MODEL_MAIN`, `GROQ_MODEL_FAST`); choose from Groq's current models page on Day 23 (don't hard-code stale names). Use JSON-schema structured output if supported by the chosen model; otherwise JSON mode + Pydantic validation + **one** retry.
- **Token/rate budget:** ≤ 6 LLM calls per run, ≤ ~4k input tokens per call, inputs are redacted *structured summaries*, response cache keyed by hash(input), exponential backoff honoring `retry-after` on 429, hard timeout 30 s per call, "AI unavailable" state on failure.
- **Tools** are read-only Python functions over in-memory data (search findings, query events, get alert, lookup MITRE, get correlation). No shell, no network, no write tools. Allowlist per agent, max 6 tool calls.
- **Evidence guard:** after generation, every cited evidence ID is checked against the IDs supplied/queried in that run. Unknown IDs → output rejected and flagged; claims without evidence → "insufficient evidence".
- **Prompt injection:** logs/reports go inside delimited data blocks; system prompt states data ≠ instructions; control characters stripped; length-capped fields; tests with injected strings ("ignore previous instructions…", tool-call lures) must produce zero unauthorized calls.
- **Demo Mode (no key):** shows *recorded* agent outputs from a real run on the demo dataset, visibly labeled "RECORDED SAMPLE — not live AI". Nothing is fabricated or presented as live.
- Confidence values are labeled "analytic estimate".

---
## 11. Reports
- **PDF:** `reportlab` (pure Python). Tables for findings/alerts/correlations; optional small matplotlib (Agg) charts. No Plotly static export. English only (Arabic shaping is out of scope).
- CSV/JSON exports from the same data objects. Each report ends with an Evidence Appendix (IDs, source file names, hashes) and a limitations section.
- Report generation must work with no LLM; AI sections are included only when real AI results exist and are labeled.

---
## 12. Test data and evaluation (graduation-thesis value)
- **Synthetic generator:** `tools/gen_demo_data.py` (seeded → deterministic) creates Apache combined logs (benign + SQLi burst + brute force + enumeration + tester-IP scan noise), `auth.log`, IOC list, and `labels.json` (ground truth per event). Use RFC 5737 addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) or private ranges.
- **Real lab samples:** run DVWA or OWASP Juice Shop in local Docker; scan with Nmap and ZAP **only your own lab**; sanitize IPs/hostnames; commit the sanitized outputs.
- **Optional public datasets:** Loghub (Apache, OpenSSH) for parsing robustness (check license; research use).
- **Metrics (measured, then reported — targets are goals, not claims):** per-rule precision/recall/F1 on labeled data, benign false-positive rate; correlation state accuracy over the 12-scenario matrix; performance: 50k-line log parsed < 30 s and < 500 MB peak; AI: schema-valid rate, evidence-ID validity rate, injection tests.
- **Comparison table** (qualitative, from official docs): CyberSentinel vs Wazuh / Splunk / Security Onion — scope, cost, deployment, strengths, limitations (honestly: not a SIEM).
- **Testing UI headless:** use `streamlit.testing.v1.AppTest` for end-to-end flows in CI; Gate 7 is a manual checklist against the deployed URL.

---
## 13. Dependencies and repo changes
`requirements.txt` (pinned): streamlit, pandas, pydantic, plotly, defusedxml, pyyaml, reportlab, groq. Optional: matplotlib. **Removed:** SQLAlchemy, kaleido, pySigma, LangGraph. `requirements-dev.txt`: pytest, pytest-cov, ruff. Add: `tools/` (offline scripts), `config/correlation.yaml`, `data/rules/*.yaml`, `data/mitre/attack_subset.json`, `core/redaction.py`, `core/bundle.py`, `docs/ADR-*.md`. `.streamlit/config.toml`: `maxUploadSize = 20`, `toolbarMode = "minimal"`.

---
## 14. Revised schedule — 35 days (replaces §9.1; same 14 phases, same modules)

| Days | Focus | Checkpoint |
|---|---|---|
| 1–2 | Phases 0–1; freeze decisions in this addendum; ADRs; repo, CI | Specs approved; CI green |
| 3–5 | Phase 2 models + Phase 3 UI shell; **skeleton deployed to Cloud** | Schemas validated; AppTest harness |
| 6–8 | Phases 3–4: dashboard, projects/assets, tester IPs, Project Bundle, passcode gate | **Gate A (D8):** foundation + bundle round-trip on Cloud |
| 9–13 | Phase 5: Nmap/ZAP/CSV/JSON importers, dedup, demo-data generator | Parsers pass incl. malicious-XML tests |
| 12–16 | Phase 6: CVSS 3.1, risk/priority, lifecycle, vulnerability views | Explainable priority breakdowns |
| 14–18 | Phase 7: CLF/CSV/JSON/auth.log ingestion, UTC normalization, invalid-row report | **Gate B (D18):** imports + normalization tested, memory within budget |
| 17–21 | Phase 8: rule engine + R001–R012 | Reproducible alerts; precision/recall measured |
| 20–23 | Phase 9: alerts → incidents, timelines, notes, audit | End-to-end event→incident |
| 22–24 | Phase 10: MITRE subset, mappings, coverage matrix | **Gate C (D24):** all engines work without LLM |
| 24–28 | Phase 11: correlation + scoring + 12-scenario matrix | **Gate D (D28):** correct states; no false "Confirmed" |
| 28–32 | Phase 12: 3 agents, guardrails, Demo Mode (recorded), rate/timeout handling | **Gate E (D32):** agents pass evidence-guard + injection tests. Agents 4–7 only if Gate E is met |
| 31–33 | Phase 13: reports, security review, evaluation chapter, resource tests | Full regression; metrics recorded |
| 34 | Cloud acceptance (Gate 7), fix-ups | Deployed workflow verified end-to-end |
| 35 | Buffer, demo rehearsal, backup demo video | Presentation ready |

If a gate fails, fix before continuing; if the schedule slips, drop stretch items (agents 4–7, KEV, NVD, Supabase) — never evidence traceability, security checks, or tests.

---
## 15. Verify on Day 1 (don't assume)
Free-plan RAM/CPU and sleep behavior · private-app/viewer options · Groq free-tier rate limits and model list · structured-output support of the chosen model · Loghub/dataset licenses · current ZAP JSON/XML field names against your own exported sample.

