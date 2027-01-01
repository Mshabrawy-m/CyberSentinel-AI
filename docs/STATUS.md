# STATUS — single source of truth

## Human notes
- If the agent runs out of tokens: open a new chat and paste the RESUME PROMPT below. All state lives in this file.
- If this file looks stale: tell the agent "Update docs/STATUS.md from the git log and current repo state, commit, then stop."
- After each task, check that a commit exists and tests are green before continuing.
- If things get confusing, `git log --oneline` plus the latest Handoff block here are the reference.

## Human reminders (assistant must repeat these at every gate)
1. ZAP parsers validated on real ZAP 2.17.1 output from a local synthetic target; not validated on a real internet application.
2. A real Apache/Nginx log sample (`tests/fixtures/logs/real/`) remains recommended; it was not a Gate B acceptance condition.
3. Record deployed Streamlit URL in Snapshot; check GitHub Actions is green after every push.
4. Treat Cloud RSS readings as observations, not the provider's limit; repeat at Gate 7 if requested.

## RESUME PROMPT (paste into a new agent chat)
Read AGENTS.md, then docs/STATUS.md. Do only NEXT ACTION. Keep replies short. When finished: run ruff+pytest, update STATUS.md, commit, stop.

## Snapshot
Day: 14 | Phase: 14 UI and docs safety polish (GATE C/D verified; GATE E pending) | Last green code commit: 26751dd (preflight 10/10 PASS; Ruff clean; 380 fast tests pass; notice-strip contrast 5.28:1 on background, 5.80:1 on surface) | Deployed URL: https://threadwatch.streamlit.app/ | Last gate passed: GATE D (human verified; `gate-c`/`gate-d` pushed at 06f1540) | Screenshots regenerated locally: 30/30 desktop/mobile PNGs clean (200, no exceptions, no blank bodies, demo data present on every page); human visual review pending.

## NEXT ACTION
GATE E (human steps)

## Task board (35-day plan; source: Addendum §14)
### Phase 0 — Planning (D1)
- [x] P0-1 PROJECT_SPECIFICATION.md
- [x] P0-2 FEATURE_BACKLOG.md (label MVP / STRETCH, per Addendum §2)
- [x] P0-3 ACCEPTANCE_CRITERIA.md (measurable, per module)
- [x] P0-4 PROJECT_ROADMAP.md (link to Addendum §14; no duplication)
- [x] P0-5 ADR-001 platform limits verified (Addendum §15) — mark each item verified/unknown
### Phase 1 — Repo & env (D1–2)
- [x] P1-1 git init, `.gitignore`, folder skeleton (Blueprint §11 + Addendum §13)
- [x] P1-2 Python 3.12 venv, pinned `requirements.txt` + `requirements-dev.txt`
- [x] P1-3 ruff + pytest config, first passing test
- [x] P1-4 `.streamlit/config.toml` (maxUploadSize=20, minimal toolbar, theme from DESIGN_GUIDE), `secrets.toml.example`, `.env.example`
- [x] P1-5 GitHub Actions: ruff + pytest
- [x] P1-6 Push to GitHub (pushed after explicit authorization)
- [x] P1-7 Minimal `app.py` with `st.navigation` (sections per DESIGN_GUIDE) + AppTest smoke test
- [x] P1-8 Install Streamlit skills: `npx skills add streamlit/agent-skills -s developing-with-streamlit` (or clone `github.com/streamlit/agent-skills`, copy `developing-with-streamlit` into `.claude/skills/`); keep `frontend-design` already present
### Phase 2 — Models (D3–5)
- [x] P2-1 Pydantic models: Project, Asset(+tester_ips), Evidence, Finding, SecurityEvent, Alert, Incident, Correlation, AgentRun, AuditLog
- [x] P2-2 Stable-ID + content-hash utilities
- [x] P2-3 Repository interface + InMemoryRepository
- [x] P2-4 Validation tests (reject malformed)
- [x] P2-5 **Deploy skeleton to Streamlit Cloud (Day 3)** — completed by human; deployment URL not recorded here
### Phase 3–4 — UI foundation, projects, assets, bundle, gate (D3–8)
- [x] P3-1 Theme + CSS (DESIGN_GUIDE) · [x] P3-2 page shells (honest empty states) · [x] P3-3 shared components (severity chip, evidence ref, KPI strip, data table)
- [x] P4-1 Project CRUD · [x] P4-2 Asset CRUD + criticality + scope + tester IPs · [x] P4-3 Project Bundle export/import (+round-trip test) · [x] P4-4 Passcode gate · [x] P4-5 import history
- [x] **GATE A (D8)** tag `gate-a`, redeploy, verify on Cloud (human verified)
### Phase 5 — Pentest import (D9–13)
- [x] P5-1 Nmap XML · [x] P5-2 ZAP JSON · [x] P5-3 ZAP XML · [x] P5-4 generic CSV/JSON + field mapping · [x] P5-5 dedup · [x] P5-6 malicious-XML/security tests · [x] P5-7 demo-data generator `tools/gen_demo_data.py` + labels.json
### Phase 6 — Vulnerability & risk (D12–16)
- [x] P6-1 CVE extraction · [x] P6-2 CVSS 3.1 calculator (+reference vectors) · [x] P6-3 priority score + breakdown · [x] P6-4 lifecycle · [x] P6-5 vulnerability pages
### Phase 7 — SOC ingestion (D14–18)
- [x] P7-1 CLF parser · [x] P7-2 CSV/JSON · [x] P7-3 auth.log · [x] P7-4 UTC normalization + tz flags · [x] P7-5 invalid-row report · [x] P7-6 batching/limits/dedup · [x] P7-7 asset binding + tester-IP tagging
- [x] **GATE B (D18) — HUMAN VERIFIED.** Cloud measurements, upload rejection, and bundle reboot round trip were supplied by the human; the 50,000-event cap remains.
- Gate B automation evidence:
  - [x] `git status -sb` and `git log origin/main..HEAD --oneline` checked; local branch was 42 commits ahead of `origin/main` before this task.
  - [x] `git push origin main` succeeded (`9aa3178..ca8a8e3`); initial sandbox DNS failure was resolved by retrying with network authorization.
  - [x] `git push --tags` succeeded; `gate-b-candidate` was pushed only after CI passed.
  - [x] `gh run list --limit 3` showed CI run `50168034342`; its quality job passed (Lint + Test).
  - [x] `curl -sI https://threadwatch.streamlit.app` returned `HTTP/1.1 303 See Other` (Streamlit authentication redirect).
  - [x] Nmap found and one authorized scan attempted; DNS resolution of `scanme.nmap.org` failed, zero hosts scanned, and no invalid/empty scan report was retained.
  - [x] Docker availability checked; Docker is unavailable, so the passive ZAP baseline was skipped.
  - [x] Sanitized real Nmap export parsed: 1 host, 4 ports, 4 service elements; all ports filtered, 0 findings, no errors. Regression asserts address, hostnames, ports, states, and service names.
  - [x] Sanitized local Nmap export parsed: 1 host, 4 open services, 4 findings, no errors. Two products were present and no versions were reported.
  - [x] ZAP JSON/XML validated against real ZAP 2.17.1 output from a local synthetic target (15 alerts, 52 instances, no errors); external internet target remains unreachable from the sandbox.
  - [x] Pre-optimization Cloud memory evidence recorded in ADR-001 from the human-supplied 50,000-row run: parse 5.994 s, detection 0.956 s, 0 alerts; RSS 293,232 KiB before, 673,888 KiB after detection/peak, 652,384 KiB after cleanup.
  - [x] Post-optimization Cloud run 1 (fresh): RSS before 200,800 KiB; after detection/peak 565,556 KiB; after cleanup 506,332 KiB; parse 5.597 s; detection 1.006 s; 0 alerts.
  - [x] Post-optimization Cloud run 2 (demo already loaded): RSS before 508,720 KiB; after detection/peak 788,280 KiB; after cleanup 690,552 KiB; parse 5.804 s; detection 1.002 s; 0 alerts.
  - [x] Human confirmed 24.5 MB upload was rejected with a clear 20.0 MB limit message.
  - [x] Human confirmed bundle export -> app reboot -> import restored identical counts.
  - [x] Decision: run 2 peaked at about 769.8 MiB, within the 600-800 MiB band but close to the internal target; keep the 50,000-event cap. Cloud upper limit remains unknown.
  - [x] Gate B human verification is complete; policy is to create/push `gate-b` only after a passing preflight. `gate-c` and `gate-d` remain absent and human-only.
### Phase 8 — Detection (D17–21)
- [x] P8-1 rule schema + YAML loader · [x] P8-2 engine (threshold/window/group_by) · [x] P8-3 R001–R012 · [x] P8-4 replay/determinism test · [x] P8-5 precision/recall on labels · [x] P8-6 scenario-based labeled dataset v2 and meaningful evaluation
- [x] P8-7 Independent labeled detection holdout and per-rule evaluation (147 events; 2 R004 misses; no false positives)
### Phase 9 — Alerts & incidents (D20–23)
- [x] P9-1 alert triage/severity · [x] P9-2 grouping · [x] P9-3 incident lifecycle + timeline + notes · [x] P9-4 audit log
### Phase 10 — MITRE (D22–24)
- [x] P10-1 `tools/build_mitre_subset.py` + `data/mitre/attack_subset.json` (ATT&CK 20.1; 706 techniques, 15 tactics; 317,744 bytes) · [x] P10-2 cached mapping service with rule-reference validation · [x] P10-3 coverage matrix (demo: 7 covered, 0 not covered, 699 not applicable) · [x] P10-4 technique search and evidence-linked detail UI (search by ID/name/tactic; 194 tests pass)
- [x] **GATE C (D24) — HUMAN VERIFIED (2026-12-28).** Deployed Cloud app: real ZAP JSON import showed 15 findings, 52 evidence items, 0 skipped, status ok; all 10 human answers `yes`. No `gate-c` tag created per instruction.
### Phase 11 — Red-to-Blue (D24–28)
- [x] P11-1 `config/correlation.yaml` · [x] P11-2 engine (Addendum §9) · [x] P11-3 13-scenario fixture matrix · [x] P11-4 coverage analysis · [x] P11-5 UI + known/unknown/not-proven view
- [x] **GATE D (D28) — HUMAN VERIFIED (2026-12-28).** Same deployed Cloud evidence (15 findings, 52 evidence items, 0 skipped, status ok), all 10 human answers `yes`; no unsupported "Confirmed" state. No `gate-d` tag created per instruction.
### Phase 12 — AI (D28–32)
- [x] P12-1 redaction module · [x] P12-2 Groq provider + structured output + retry/backoff · [x] P12-3 BaseAgent + tool allowlist + limits · [x] P12-4 Analyst agent · [x] P12-5 SOC Investigator · [x] P12-6 Reporter · [x] P12-7 evidence-ID guard · [x] P12-8 injection tests · [x] P12-9 recorded Demo Mode · [x] P12-10 human-review step
- [x] AI Settings: explicit consent, configured-key/model indicators, and call-budget visibility; AI remains off by default.
- [x] GATE E tooling prepared: one-call Groq smoke check, consent-gated Settings check, and FakeProvider recorded-output dry-run. Human verification remains pending.
- [ ] Gate E human verification response (2026-12-24): all seven result fields were blank; no live checks or recording were verified, and no `gate-e` tag was created. Rotate the credentials exposed in the conversation before any future live test.
- P12-3 note: Evidence for agents is layered: title / summary / full detail; agents get titles+summaries and fetch detail by evidence ID on demand (saves tokens).
- [ ] **GATE E (D32) — HUMAN VERIFICATION REQUIRED.** Verify the AI workflow before creating `gate-e`; splitting into agents 4–7 is stretch-only.
### Phase 13 — Reports, security, eval, deploy (D31–35)
- [x] P13-1 report data model · [x] P13-2 PDF (reportlab) · [x] P13-3 CSV/JSON export · [x] P13-4 upload+prompt-injection security review and SEC-01 mitigation · [x] P13-5 evaluation chapter (metrics, Wazuh/Splunk comparison) · [x] P13-6 full regression + AppTest e2e + resource test
- [ ] P13-7 Cloud acceptance (Gate 7) D34 · [ ] P13-8 demo rehearsal + backup video D35

### Phase 14 — Hardening backlog (requested order)
- [x] M02 — Overview dashboard: exact project KPIs, readiness, recent 10 audit entries, blind spots, empty state, and count tests.
- [x] FLOW-01 — One-session demo AppTest through detection, grouping, incident, correlation approve/revoke, FakeProvider, report gating, and bundle round-trip.
- [x] M01 — Two-session AppTest proves project and asset data stay isolated.
- [x] P13-1..P13-3 — Report data model, PDF, and CSV/JSON exports.
- [x] P13-4 — Security review and mitigation for imported, unauthenticated approvals.
- [x] P13-5 — Evaluation chapter with regenerated v2 and independent holdout metrics.
- [x] P13-6 — Full regression/resource test.
- [ ] P13-7 — Cloud acceptance (Gate 7).
- [ ] P13-8 — Demo rehearsal and backup video.

## Session log (newest first; one line each)
| Date | Task | Result | Commit |
| 2027-01-01 | Screenshot capture fixes and 30/30 PNG regeneration | Expanded sidebar navigation via "View 5 more", dismissed mobile sidebar overlay after each sidebar click, and waited for a stable idle body after primary actions so detection results exist before Alerts/Incidents are captured; added `_is_busy_body` unit test. Local capture (venv + `PLAYWRIGHT_BROWSERS_PATH=E:\pw-browsers`, `TEMP/TMP=E:\pw-temp`) produced 30/30 clean PNGs (200, no exceptions, no blank bodies, demo empty-state assertions pass). Ruff clean. | pending |
| 2027-01-01 | Human-review UI fixes and demo safety docs | Screenshot capture now uses one Streamlit session with sidebar navigation, asserts demo data per page, and fails non-zero with named page; mobile `initial_sidebar_state="auto"` with visible toggle test and Overview fallback links; single quiet notice strip (13px muted, >=4.5:1 contrast) with passcode-off notice only when no passcode is configured; Overview "Start here" empty state with primary "Load demo dataset" and plain "Create a project" link, no "Go to" expander when empty; h1 24px/600 and 15px muted subtitle; sidebar wordmark and 15 distinct valid Material icons; `DEMO_SCRIPT.md` warns against refresh/URL navigation and requires bundle export immediately after demo load. Ruff clean, 379 fast tests pass. **Existing `docs/screenshots/*.png` are stale and must be regenerated by the human locally.** | cde68e6, 58f4481, 7cc61bc, 9334bdd, e67264f, 834beed, 8afa397, 960bf4e, pending |
| 2026-12-30 | Final docs refresh | Regenerated TEST_REPORT (372 full / 369 fast / 86% coverage / preflight 10/10, 7c122ad), updated EVALUATION with measured Cloud load tests (565,556/788,280 KiB peaks) and real ZAP 2.17.1 local-synthetic validation (15 alerts, 52 instances, JSON/XML equivalent, 3 observations), aligned DEMO_SCRIPT to current UI labels/timing, refreshed README limits/screenshots, added LIMITATIONS.md; NEXT ACTION remains GATE E | e3501b4, d352add, d38732a, fcc27de, pending |
| 2026-12-30 | Readable validation, next-step guidance, screenshot capture | Shared `ui/validation.py` maps all common Pydantic error types to short sentences (no pydantic URL/input/class names) across every form; required `*` markers; Asset type selectbox with blank placeholder; next-step messages after Project/Asset creation; `Load demo dataset` on Overview empty state and Projects in all states; DEV-ONLY pinned Playwright capture script reusing `app.py` registry, README docs, pure unit tests; 30/30 desktop/mobile PNGs generated clean (200, no exceptions, no blank bodies); Ruff clean, 368 fast tests pass | a7ab014, d4882dd, eae3250 |
| 2026-12-28 | ZAP informational observations | Added `FindingKind.OBSERVATION` for ZAP riskcode 0; dedicated Observations filter/label/table in Vulnerabilities, excluded from vulnerability counts, priority KPI, and correlation; own PDF/CSV/JSON report sections and evidence links; v1 bundle migration for legacy ZAP INFO findings (`SCHEMA_VERSION` stays 1, JSON shape unchanged); `zap_real` regression expects 12 vulnerabilities + 3 observations and JSON/XML equivalence includes `kind`; 348 tests pass, Ruff clean | feat(findings): classify ZAP info as observations |
| 2026-12-28 | Gate C/D human verification | All 10 human answers recorded `yes`; line 2 evidence: "the real ZAP JSON import on the deployed Cloud app showed 15 findings, 52 evidence items, 0 skipped, status ok" (human confirmed on https://threadwatch.streamlit.app/). Ticked GATE C and GATE D in STATUS; `gate-c`/`gate-d` tags pushed at 06f1540 | docs: verify Gate C/D |
| 2026-12-28 | Pentest import format detection | Bounded 4 KB prefix detection preselects Report format; mismatched selection shows a plain warning with one-click switch; raw suffix error replaced with human sentence; preview-before-confirm unchanged; all fixtures including `real/` covered; Ruff clean, fast suite and preflight pass | e8a098c, e8a098c |
| 2026-12-27 | Gate C/D verification attempt | Partial human Cloud results (2026-12-27): demo yes, ZAP JSON imported but finding count blank, detection/alerts yes, alert->incident yes, MITRE yes, Red-to-Blue no-API-key yes, no pre-approval Confirmed yes, approval-reason/refuse+revoke yes, no unapproved success claim yes. No `gate-c`/`gate-d` tag created because field 2 (ZAP finding count) is blank. Fix: report the exact imported ZAP findings number (expected 15 for `zap_real.json`) to close Gate C/D. | pending |
| 2026-12-27 | Real-format ZAP validation | Added local-only weak target (`tools/zap_local_target.py`), ran passive ZAP 2.17.1 scan (15 alerts, 52 instances, 0 errors), sanitized JSON/XML fixtures, fixed `@host`/`@name` site mapping and preserved confidence/wascid/reference in evidence excerpts; `MAX_FIELD_LENGTH=4096` truncates 2 long descriptions/excerpts (cap unchanged); 320 fast tests pass, Ruff clean; internet-app validation still pending | f98c13d, ea1f600, d5197e7 |
| 2026-12-27 | Venv rule and preflight example-secret guard | Required project venv in AGENTS §0; preflight now fails on filled KEY/TOKEN/SECRET/PASSCODE values in tracked `*.example` files while allowing model names; venv Ruff clean, 314 fast tests pass, pip check and 10/10 preflight checks pass; two unpushed commits scanned clean for key-like patterns; ZAP real fixtures still absent | 31983ee, 6958d4a |
| 2026-12-24 | Groq model template setup | Set the example main/fast model IDs to `openai/gpt-oss-120b` and `openai/gpt-oss-20b`; kept API key blank; Ruff clean and 13 FakeProvider/config/Settings tests pass. No live API check; Gate E remains blocked pending credential rotation and human checks | pending |
| 2026-12-24 | Gate E verification attempt | All human result fields were blank; did not run live AI tooling or create `gate-e`. Credentials included in the conversation must be revoked/rotated before another live test; Gate E remains unchecked | pending |
| 2026-12-22 | Gate B Cloud evidence | Recorded the two human-supplied post-optimization runs and retained the 50k cap because the second peak was 769.8 MiB | 99fc4c5 |
| 2026-12-22 | Gate B human verification | Marked verified from the human's yes/no acceptance results; upload rejection and bundle reboot round trip passed; real ZAP export deferred to Gate C | docs: verify Gate B with Cloud evidence |
| 2026-12-22 | Best-effort memory release | Added GC/glibc trim after imports and detection, Diagnostics RSS-after-trim output, and call-site/resource regressions; full suite 316 passed in 119.54 s, Ruff clean | 7d55e95 |
| 2026-12-22 | P13-6 full regression | 310 tests pass in 128.48 s including slow tests; 87.2% source coverage (307 fast tests); 50k resource/AppTest page-state regressions pass with a 192 MiB RSS variance margin; Ruff, pip check, and 10/10 preflight checks pass; report in TEST_REPORT.md | 260361c |
| 2026-12-22 | STATUS handoff | Removed the stale slow-test blocker (ADR-001 isolated median 18.236 s), retained remaining blockers, and set NEXT ACTION to the Gate B human checklist; Ruff clean, 305 fast tests pass | docs: set Gate B acceptance next action |
| 2026-12-22 | Preflight command validation | Fixed direct `python tools/preflight.py` execution; all 10 checks pass, 305 fast tests pass, secret scan reported only informational header-only PEM references by file/count | 91efab1 |
| 2026-12-22 | Defense demo script | Added a timed seven-minute synthetic-evidence walkthrough, evidence/approval honesty points, evaluation-only Q&A numbers, and Cloud/Groq fallback | docs: add seven-minute defense demo script |
| 2026-12-22 | Cloud acceptance checklist | Added exact deployed-app paths for Gates B/C/D/E and Gate 7, full workflow/restart checks, twice-run diagnostics table, and the agreed memory-cap decision rule | docs: add Cloud acceptance checklist |
| 2026-12-22 | Push preflight | Added single-command PASS/FAIL checks for quality, secret patterns, configuration, pins, ignore rules, gate tags, and clean published branch; five pure-check tests pass | chore: add repository preflight checks |
| 2026-12-20 | 50k project event cap | Lowered unique normalized events per project to 50k, kept the separate 100k per-import parser bound, updated the UI message, README, ADR and project instructions; Ruff clean, 300 fast tests pass | perf(soc): cap project events at 50k |
| 2026-12-20 | Categorical detection compatibility | Fixed URI normalization order after AppTest exposed categorical `fillna` failure and preserved legacy mutable string dtypes for other consumers; 11 affected AppTests pass, final fast suite 300 pass, Ruff clean | 424b7a9, 3463f24 |
| 2026-12-20 | Parse-to-detection memory optimization | Streamed CLF decode, bounded repeated strings, projected/categorized detection columns, released parser copies before detection, added Windows RSS and bounded caches; local 50k peak 408.0 MiB vs 466.9 MiB baseline | 8209ec2 |
| 2026-12-20 | Gate B memory profile | Recorded supplied Cloud 50k run and isolated Windows baseline by stage/per-column; identified parser intermediates, retained import copies, and over-wide DataFrame; Gate B remains unchecked | ce3b459 |
| 2026-12-20 | GATE E tooling preparation | Added one-call smoke checks for both models, consent-gated Settings check, FakeProvider recording dry-run, metadata and rejected-output preservation; environment model configuration supported; Ruff clean, 296 fast tests pass; no live Groq call; Gate E remains human-unverified | 6af9582, 047eca1, 205266d, 369801d, b14f2d8, 7fe950b, f12e288 |
| 2026-12-20 | P13-5 | Added thesis-ready evaluation, regenerated v2/holdout tables, correlation matrix, FakeProvider evidence, local performance and official-source comparisons; 281 fast tests pass, Ruff clean | docs: add evaluation chapter |
| 2026-12-20 | Navigation after unlock | Moved navigation to expanded sidebar, removed toolbar/header hiding, added all-page Overview fallback and unlock/AppTest/CSS regressions; 281 fast tests pass | fix(ui): keep navigation visible after unlock |
| 2026-12-18 | P13-3 | Added Full/Share-safe JSON, PDF, and per-table CSV downloads; 278 fast tests passed, Ruff clean; demo PDF 0.163 s / 174,443 bytes | feat(reports): add safe exports and page |
| 2026-12-18 | P13-2 | Added escaped in-memory ReportLab PDFs and text-extraction tests; pypdf is dev-only | cdcc81d |
| 2026-12-18 | P13-1 | Added deterministic report model, AI review labels, solution-based recommendations, and capped tables | bbd34b6 |
| 2026-12-18 | SEC-01 / FLOW-01 | Imported confirmations are downgraded until locally approved; full demo flow exposed and regression-tested bundle IP normalization; Ruff clean, 266 fast tests pass; CI 50390503072 passed | 983b2f0 |
| 2026-12-18 | M01 | Added two-AppTest-session project/asset isolation regression | 59605c2 |
| 2026-12-18 | M02 | Added exact-count Overview dashboard, readiness, recent audit, blind spots, empty state, and rendered count test | ef72d62 |
| 2026-12-18 | Audit | Compared all 12 modules with acceptance tests; recorded security, quality, Cloud, UI and documentation findings; 256 fast tests passed, slow CLF budget failed; no Critical/High-S fixes qualified | docs(audit): record readiness review |
| 2026-12-18 | P12-10 | Added consent-gated agent UI, redacted preview, Accept/Edit/Reject audit trail, and report filtering; AppTest/review tests pass, Ruff clean, 256 fast tests pass | feat(ai): gate agent outputs on human review |
| 2026-12-18 | P12-9 | Added real-key recorder for parsed synthetic demo data; absent recording shows an honest empty state and saved samples are labeled not live. Test-fixture UI and loader: 3 passed | feat(ai): add recorded demo mode |
| 2026-12-18 | P12-6 | Added Reporter grounded only in supplied report evidence; priorities restricted to deterministic allowed actions; 10 agent tests pass, Ruff clean | feat(ai): add deterministic-data reporter |
| 2026-12-18 | P12-5 | Added alert/incident investigator; validates all citations and ATT&CK IDs against the loaded subset; 7 agent tests pass, Ruff clean | feat(ai): add evidence-grounded SOC investigator |
| 2026-12-18 | P12-4 | Added typed Analyst output, evidence guard and confirmed-state success-claim rule; 13 targeted tests pass, Ruff clean | feat(ai): add evidence-grounded analyst |
| 2026-12-18 | AI Settings | Added opt-in consent, non-secret configuration indicators, and per-run budget visibility; AppTest passes, Ruff clean | feat(settings): add AI consent controls |
| 2026-12-18 | P12-8 | Added control-character stripping and injection tests proving prompt lures cannot execute unlisted tools; 12 AI tests pass, Ruff clean | test(ai): block injected agent tool calls |
| 2026-12-18 | P12-7 | Rejects any unknown citation and replaces uncited claims with "insufficient evidence"; 4 agent tests pass, Ruff clean | feat(ai): validate generated evidence IDs |
| 2026-12-18 | P12-3 | Added bounded BaseAgent, project-scoped read-only tools, and audited run metadata; Ruff clean, agent tests pass | feat(ai): add read-only agent framework |
| 2026-12-18 | P12-2 | Added bounded provider, schema fallback, one repair, redacted cache and retry tests. Groq documentation verified in ADR-001. Ruff clean, 233 fast tests pass | feat(ai): add bounded structured provider |
| 2026-12-18 | P12-1 | Added session-local pseudonyms and irreversible secret masking. Ruff clean, 227 fast tests passed before the final redaction regression, and all 3 redaction tests pass | feat(ai): add session redaction |
| 2026-12-18 | CI split | Measured the full suite at 55.91 s. The 19.15 s CLF test and detection performance test already have slow markers. Requested gate tags point to 0463ff0, with human checks still pending | ci: split slow tests |
| 2026-12-18 | P11-5 | Added review page, audited decisions, scenario evaluation notes and bundle approval validation; ruff clean, 227 tests pass. Local HTTP check timed out | feat(correlation): add review page |
| 2026-12-18 | P11-4 | Added per-finding rule and asset source coverage with blind spots; ruff clean, 224 tests pass | feat(correlation): report source blind spots |
| 2026-12-18 | P11-3 | Added 13 scenarios, threshold boundaries, confirmation guard and shuffled replay; ruff clean, 223 tests pass | test(correlation): cover scenario and score boundaries |
|---|---|---|---|
| 2026-12-18 | P11-2 | Added vectorized asset-bound scoring, source types, scan timestamps and audited approval/revocation; ruff clean, 201 tests pass | feat(correlation): score asset-bound evidence |
| 2026-12-18 | P11-1 | Validated scoring caps, thresholds and reviewed finding-class rule mappings; ruff clean, 199 tests pass | feat(correlation): validate scoring configuration |
| 2026-12-18 | Real Nmap services | Sanitized local export: 1 host, 4 open ports and 4 exposure findings; no product versions supplied or parser errors. Ruff clean, 195 tests pass | fix(pentest): validate nmap with open services |
| 2026-12-18 | P10-4 | Added tactic-grouped coverage table, searchable technique detail, and links to imported findings/alerts by evidence ID; ruff clean and 194 tests pass | feat(mitre): add ATT&CK technique search and coverage UI |
| 2026-12-18 | P10-3 | Added rule/import evidence coverage service; demo data measures 7 covered, 0 not covered, 699 not applicable of 706 | feat(mitre): compute evidence-based coverage |
| 2026-12-18 | P10-2 | Added cached strict schema/service; all rule and reviewed class references resolve; typed subset load peaks below 8 MiB | feat(mitre): validate cached ATT&CK mappings |
| 2026-12-18 | P10-1 | Downloaded official Enterprise ATT&CK 20.1 STIX and generated compact 706-technique/15-tactic subset (317,744 bytes) | feat(mitre): build compact ATT&CK subset |
| 2026-12-18 | Real pentest sample | Validated sanitized Nmap export: 1 host, 4 filtered ports/services, 0 findings and no parser errors; ZAP sample absent | fix(pentest): validate against real exports |
| 2026-12-18 | Gate B automation | Pushed main and candidate tag after CI run 50168034342 passed; app returned HTTP 303; ZAP export and Cloud memory remain pending | docs: record gate B automation results |
| 2026-12-17 | P9-3 follow-up | Incidents can be created from selected alert IDs as well as a group; ruff clean and 182 tests pass | fix(incidents): support selected-alert creation |
| 2026-12-17 | P9-4 | Added read-only filtered audit history and formula-safe CSV; SOC imports/mapping saves now write audit entries; full suite 182 passed | feat(audit): add read-only audit history |
| 2026-12-17 | P9-3 | Added group-based incident creation, explicit audited lifecycle, deterministic UTC event/alert/note timeline, asset-related findings, and demo flow; full suite 179 passed | feat(incidents): add audited incident workflow |
| 2026-12-17 | P8-7 | Added an independent 147-event holdout and per-rule evaluation; R004 recall 0.818 with two documented misses, no false positives; rules unchanged | eval(detection): add independent holdout |
| 2026-12-17 | Inspection | `tests/fixtures/pentest/real/` is absent; real Nmap/ZAP validation remains an open known issue | — |
| 2026-12-17 | P9-2 | Added stable 30-minute source/asset groups, filters and evidence detail, plus demo-to-detection-to-triage audit flow; 174 tests pass | feat(alerts): group and triage alerts |
| 2026-12-17 | P9-1 | Added explicit alert status transitions, reason-gated analyst severity overrides, and audit entries; lifecycle tests pass | feat(alerts): add audited triage lifecycle |
| 2026-12-17 | P8-6 | Added deterministic v2 dataset with 3,200 benign web + 520 auth events and positive/near-miss cases for R001–R012; parser/evaluator and attack-dense 50k checks pass | eval(detection): add scenario-based dataset v2 |
| 2026-12-17 | P8-5 | Evaluated all rules on 32 labeled synthetic events; documented per-rule metrics and 50k throughput (1.117 s, 3.0 MiB traced peak) | eval(detection): measure rules on synthetic demo |
| 2026-12-17 | P8-4 | Verified identical alert IDs and evidence under repeat and shuffled replay; exact and beyond-window boundaries pass | test(detection): verify deterministic replay |
| 2026-12-17 | P8-3 | Implemented R001–R012 YAML rules, project R011 settings, IOC applicability, and Detections workflow; targeted rule and AppTest checks pass | feat(detection): implement rules and UI |
| 2026-12-17 | P8-2 | Added vectorized threshold/window/group detection over selected EventStore columns; engine and bundle compatibility tests pass | feat(detection): add vectorized rule engine |
| 2026-12-17 | P8-1 | Added strict Pydantic schema, safe YAML loader, regex safety checks, and twelve YAML rule definitions; schema/loader tests pass | feat(detection): load validated YAML rules |
| 2026-12-14 | P7-5 | Added per-import total/parsed/skipped counts, full invalid-reason counts, first 50 sanitized examples, and CSV of all invalid line numbers/reasons; 138 tests pass; 50k CLF: 18.393 s, 209.0 MiB peak | feat(soc): report invalid log rows |
| 2026-12-14 | P7-4 | Sorted tabular and auth.log parser events by normalized UTC timestamp while preserving input order for ties; aware/naive timestamps and DST edges covered; 20 parser tests pass | fix(soc): sort normalized events by UTC |
| 2026-12-14 | P7-1 | Added bounded Combined Log Format parsing with anchored compiled regex, path/query and request metadata extraction, sorted UTC events, preview and asset-bound confirmation; targeted parser and AppTest pass | feat(soc): parse Combined Log Format |
| 2026-12-14 | P7-7 | Imports bind events to the selected asset, tag tester IPs as assessment activity, refresh tags after asset edits, and show activity counts; 130 tests pass | feat(soc): tag tester-IP activity |
| 2026-12-14 | P7-6 | Added project-wide 100k unique-event cap with atomic rejection, deduplication, duplicate counts, and per-import/project memory estimates; 129 tests pass | feat(soc): enforce event cap and dedup |
| 2026-12-14 | P7-3 | OpenSSH auth.log parser extracts user, source IP, port and outcomes; requires chosen year, rolls Dec→Jan, flags year/timezone assumptions; demo labels and DST cases covered; 126 tests pass | feat(soc): parse Linux auth.log SSH events |
| 2026-12-14 | P7-2 | Mapped CSV/JSON/NDJSON imports, project-scoped mapping reuse, UTC normalization, bounded invalid-row previews, and confirmation flow; established repository-backed EventStore; 119 tests pass | feat(soc): import mapped CSV and JSON logs |
| 2026-12-13 | P6-5 | Priority-sorted vulnerability/exposure review with filters, evidence/CVE details, cross-source links, breakdown, and audited status form; demo-to-review AppTest passes; 108 tests pass | feat(vuln): add findings review page |
| 2026-12-13 | P6-4 | Explicit lifecycle transition table rejects invalid changes; all changes require actor/note and special states require reason; audit tests pass (106 total) | feat(vuln): add audited finding lifecycle |
| 2026-12-13 | P6-3 | Priority score uses CVSS×10 or severity fallback, asset criticality multiplier, cap, and deterministic breakdown; KEV hook documented; 102 tests pass | feat(vuln): calculate priority breakdown |
| 2026-12-13 | P6-2 | Strict v3.1 vector parser and FIRST Roundup/base-score implementation; all six requested reference scores match; v4.0 remains display-only; 100 tests pass | feat(vuln): implement CVSS v3.1 calculator |
| 2026-12-13 | P6-1 | Bounded offline CVE extraction normalizes IDs across finding text and cited evidence; 79 tests pass | feat(vuln): extract CVEs from evidence |
| 2026-12-13 | P5-7 | Seeded synthetic logs, labels, and matching Nmap/ZAP reports generated; Projects action imports reports through normal parsers; 77 tests pass | feat(pentest): add deterministic demo data |
| 2026-12-13 | P5-5 | Repeat imports skip stable dedup keys and report duplicate count; cross-source CWE/CVE+URI matches remain separate and link; 74 tests pass | feat(pentest): deduplicate imports and link related findings |
| 2026-12-13 | P5-4 | Bounded generic CSV/JSON findings import with reusable project mappings, severity validation, preview and confirmation; 72 tests pass | feat(pentest): add mapped CSV and JSON imports |
| 2026-12-13 | P5 UI | Pentest page previews Nmap/ZAP parses before confirmation; imports findings, evidence, audit, and per-project history; 69 tests pass | feat(pentest): add report import workflow |
| 2026-12-13 | P5-6 | Security tests reject malicious XML/XXE, malformed and oversized input, invalid encodings, count abuse; injection stays inert | test(pentest): reject hostile report inputs |
| 2026-12-13 | P5-3 | Safe OWASP ZAP XML parser shares normalized fields and stable finding IDs with traditional JSON; equivalence test passes | feat(pentest): parse ZAP XML |
| 2026-12-13 | P5-2 | Traditional ZAP JSON parser groups alert instances, maps deterministic severity scores, and retains JSON Pointer evidence | feat(pentest): parse ZAP traditional JSON |
| 2026-12-13 | P5-1 | Safe UTF-8 Nmap XML parser creates exposure findings with source hashes, XPath evidence, and CVE extraction; ruff/tests pass | feat(pentest): parse Nmap XML exposures |
| 2026-12-13 | P4-5 | Per-project import history service and Projects table record import metadata, hashes, counts, outcomes, and errors; checks pass | feat(import-history): record project file imports |
| 2026-12-13 | P4-4 | Optional APP_PASSCODE session gate with constant-time compare, five-attempt cooldown, and AppTest coverage; checks pass | feat(auth): gate app with session passcode |
| 2026-12-13 | P4-3 | Canonical JSON bundle export/import with strict validation, hash, size, and schema checks; round-trip and rejection tests pass | feat(bundle): add validated project bundles |
| 2026-12-13 | P4-2 | Project-owned asset CRUD, scope authorization, input validation, audit log, and AppTest flow; ruff/tests pass | feat(assets): add asset CRUD |
| 2026-12-13 | P4-1 | Project CRUD service and page with defaults, validation, audit log, and cascading asset deletion; ruff/tests pass | feat(projects): add project CRUD |
| 2026-12-12 | P3-3 | Shared UI components, placeholder gallery, and component AppTest coverage; ruff/tests pass | feat(ui): add reusable components and gallery |
| 2026-12-12 | P3-2 | Fourteen grouped page shells, exact next steps, and persistent privacy banners | feat(ui): complete empty page shells |
| 2026-12-12 | P3-1 | Design tokens and 99-line CSS theme with quiet chrome and semantic colors | feat(ui): add design tokens and theme |
| 2026-12-12 | Repo docs | Tracked agent instructions, design guide, and blueprint; pushed to main | chore: track agent instructions and docs |
| 2026-12-12 | P2-4 | Valid entities accepted; malformed IP, evidence, enum, and timestamps rejected; ruff/tests pass | test(core): cover model validation |
| 2026-12-12 | P2-3 | Typed in-memory repository, isolated copies, session-state adapter | feat(core): add in-memory repository |
| 2026-12-12 | P2-2 | Stable IDs and §5 finding/event dedup keys with determinism tests | feat(core): add stable IDs and dedup keys |
| 2026-12-12 | P2-1 | Strict Pydantic domain models for all requested entities | feat(core): add strict domain models |
| 2026-12-12 | P1-7 | Grouped page shells and AppTest smoke coverage; ruff and pytest pass | feat(ui): add Streamlit page shells |
| 2026-12-12 | P1-5 | Python 3.12 GitHub Actions CI for ruff and pytest | ci: add GitHub Actions workflow |
| 2026-12-12 | P1-4 | Streamlit theme/config and secret examples; ignore rules verified | chore: Streamlit config and env examples |
| 2026-12-12 | P1-8 | Official developing-with-streamlit skill installed and read | chore: add streamlit agent skill |
| 2026-12-12 | P1-3 | Ruff clean; pytest import test passes | chore: lint and test config |
| 2026-12-12 | P1-2 | Python 3.12 venv and exact pins installed; pip check passes | chore: pinned dependencies |
| 2026-12-12 | P1-1 | Ignore rules and package/data skeleton created | chore: repo skeleton |
| 2026-12-12 | Step 1 | Addendum §1 RAM and privacy rows amended per ADR-001 | docs: amend addendum per ADR-001 |
| 2026-12-12 | P0-1–P0-4 | Planning docs created; docs-only checks not run | docs: phase 0 planning documents |
| 2026-12-12 | P0-5 | Platform limits researched; unknowns and design changes recorded | docs: ADR-001 platform limits |

## Decisions / ADRs (link or one-liners)
- v2.1 addendum decisions are frozen; changes need an ADR line here.

## Blockers / known issues
- Local Streamlit HTTP agent API requests time out in the execution environment; app startup and AppTest succeed, and the server logged no warnings.
- ZAP parsers validated on real ZAP 2.17.1 output from a local synthetic target; not validated on a real internet application.
- Project Bundle SHA-256 is not an authenticity signature; imported audit history must not be treated as trusted.
- Gate C and Gate D human verification closed on 2026-12-28 (15 findings, 52 evidence items, 0 skipped, status ok); no `gate-c`/`gate-d` tags were created per instruction.
- Gate E live verification is blocked: credentials were exposed in the conversation, and the requested Cloud result fields were blank. Revoke/rotate the Groq API key and app passcode, store replacements only in the Cloud secrets manager, then complete every human verification field. Do not create `gate-e` until all checks pass and a secret scan confirms no credential exposure.

## Handoff block (agent fills when stopping mid-task or >70% context)
- Task in progress: 
- Branch / last commit: 
- Done so far: 
- Remaining steps: 
- Files touched: 
- Gotchas / failing tests: 





















