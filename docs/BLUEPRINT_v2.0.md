# CyberSentinel AI

## Complete Graduation Project Blueprint

**Version:** 2.0\
**Project type:** AI-Powered Penetration Testing & SOC Analysis
Platform\
**Primary deployment target:** Streamlit Community Cloud --- Free Plan\
**Development approach:** Vibe Coding, incremental implementation,
test-driven delivery\
**Estimated timeline:** 28 days (4 weeks)\
**Implementation plan:** Same 14 phases grouped into 4 accelerated weekly releases

------------------------------------------------------------------------

# 1. Project Overview

CyberSentinel AI is a modular cybersecurity platform that analyzes
authorized penetration-testing results, ingests and investigates
security logs, detects suspicious activity, maps evidence to MITRE
ATT&CK, correlates vulnerabilities with SOC evidence, and produces
actionable defensive recommendations and security reports.

### Core domains

1.  Authorized Penetration Testing Results Analysis.
2.  Security Operations Center (SOC) Log Analysis.
3.  Agentic AI for Automated Security Analysis.
4.  Red-to-Blue Intelligence and Evidence Correlation.

### Main objectives

-   Import and analyze reports from authorized security assessments.
-   Identify, normalize, classify, and prioritize vulnerabilities.
-   Ingest CSV and JSON security logs.
-   Detect suspicious events using explainable rules.
-   Group alerts and investigate incidents.
-   Map relevant evidence to MITRE ATT&CK.
-   Correlate penetration-testing findings with SOC evidence.
-   Assess detection coverage and identify defensive gaps.
-   Use specialized AI agents to investigate evidence and recommend
    actions.
-   Generate traceable PDF, CSV, and JSON reports.

### Security and deployment boundaries

The Cloud application must not run Nmap, OWASP ZAP, exploit frameworks,
privileged processes, or persistent scanning services. Scans are
performed separately in an authorized local or controlled testing
environment. Their output is imported into CyberSentinel AI.

The platform must not: - Automatically exploit vulnerabilities. - Scan
arbitrary public targets from Streamlit Cloud. - Open inbound ports or
require privileged processes. - Depend on persistent background
workers. - Treat the Cloud local filesystem as permanent storage. -
Claim that a vulnerability was exploited merely because it exists. -
Execute uploaded files, scripts, commands, or report content.

------------------------------------------------------------------------

# 2. Product Identity and Scope

**Project name:** CyberSentinel AI\
**Full title:** AI-Powered Penetration Testing & SOC Analysis Platform

**Product description:** An intelligent security platform that
transforms penetration-testing evidence and security logs into
actionable threat intelligence, incident investigations, and defensive
recommendations.

### Product pillars

  -----------------------------------------------------------------------
  Pillar                              Purpose
  ----------------------------------- -----------------------------------
  Offensive Security                  Authorized assessment results and
                                      vulnerability analysis

  Defensive Security                  SOC log analysis, detection,
                                      alerts, and incidents

  Agentic AI                          Specialized agents that use
                                      controlled application tools

  Red-to-Blue Intelligence            Evidence-based correlation between
                                      vulnerabilities and attack activity
  -----------------------------------------------------------------------

### Out of scope for the Cloud MVP

-   Running live Nmap or ZAP scans on Streamlit Cloud.
-   Exploitation or payload delivery.
-   Autonomous changes to firewalls, servers, or production systems.
-   Real-time network packet capture.
-   Always-on monitoring agents.
-   Unreviewed automatic incident response.

------------------------------------------------------------------------

# 3. Functional Modules

The product is divided into 12 main modules.

  ------------------------------------------------------------------------
                           No. Module                Responsibilities
  ---------------------------- --------------------- ---------------------
                             1 Authentication &      User identity,
                               Workspace             workspaces, access
                                                     boundaries; optional
                                                     for initial demo

                             2 Security Dashboard    Security posture,
                                                     findings, alerts,
                                                     incidents, trends

                             3 Asset Management      Projects, assets,
                                                     criticality,
                                                     authorized scope

                             4 Pentest Import Engine Import Nmap, ZAP,
                                                     CSV, JSON, and
                                                     supported XML reports

                             5 Vulnerability         Normalize findings,
                               Management            severity, CVSS,
                                                     prioritization,
                                                     remediation

                             6 SOC Log Analyzer      CSV/JSON ingestion,
                                                     field mapping,
                                                     normalization

                             7 Threat Detection      Rule-based detection
                               Engine                and evidence
                                                     generation

                             8 Alert & Incident      Alert triage,
                               Management            grouping, incident
                                                     lifecycle, timelines

                             9 MITRE ATT&CK          Tactics, techniques,
                               Intelligence          mappings, coverage

                            10 Red-to-Blue           Correlate
                               Intelligence          vulnerabilities,
                                                     assets, logs, alerts,
                                                     and evidence

                            11 Agentic AI Center     Specialized agents,
                                                     orchestration,
                                                     controlled tool use

                            12 Reporting & Audit     PDF/CSV/JSON reports
                               Center                and audit history
  ------------------------------------------------------------------------

Each module should have: - Defined input and output schemas. - A
dedicated service/business-logic layer. - UI components separated from
business logic. - Unit tests. - Integration tests where appropriate. -
Error handling and documentation. - Evidence traceability for security
conclusions.

------------------------------------------------------------------------

# 4. System Architecture

Use a layered architecture so that UI failures or LLM outages do not
compromise deterministic security analysis.

``` text
                    CYBERSENTINEL AI
                           |
                 PRESENTATION LAYER
       Streamlit Pages / Dashboard / Upload / Reports
                           |
             APPLICATION & WORKFLOW LAYER
       Project Services / Validation / Workflow Controller
                           |
             +-------------+-------------+
             |                           |
       OFFENSIVE ENGINE             DEFENSIVE ENGINE
       Pentest Parsers              Log Ingestion
       Finding Normalizer           Event Normalizer
       Vulnerability Engine         Detection Engine
       Risk Assessment              Alert & Incident Engine
             |                           |
             +-------------+-------------+
                           |
               INTELLIGENCE & AI LAYER
       MITRE ATT&CK / Red-to-Blue Correlation
       Agent Orchestrator / AI Agents / Recommendations
                           |
                 DATA & INTEGRATION LAYER
       Pydantic Models / Repositories / SQLite or PostgreSQL
       Groq Provider / MITRE Data / File Import & Export
```

### Architectural principles

1.  UI code must not contain core security calculations.
2.  Deterministic Python engines must calculate risk and detection
    results.
3.  AI agents may interpret and investigate engine outputs, but must not
    invent evidence.
4.  Every finding, alert, incident, and correlation must reference its
    source evidence.
5.  All external data is untrusted until validated.
6.  The core application must function without an LLM API key.
7.  Storage must be abstracted so local and cloud backends can differ.
8.  Every external integration must have error handling and a fallback
    strategy.

### Example end-to-end workflow

1.  User creates a security project.
2.  User registers an authorized asset.
3.  User imports Nmap XML and/or an OWASP ZAP report.
4.  Import adapters validate and normalize the report.
5.  Vulnerability Engine classifies findings and calculates supported
    risk metrics.
6.  User imports security logs.
7.  SOC Engine normalizes events and runs detection rules.
8.  MITRE service maps supported evidence to relevant techniques.
9.  Correlation Engine links evidence across assets, time, IPs, and
    event patterns.
10. Agents investigate the structured results.
11. Human reviewer checks recommendations and conclusions.
12. Report Engine generates an evidence-backed report.

------------------------------------------------------------------------

# 5. Agentic AI Architecture

The system should use specialized agents with constrained tools, not
multiple chatbots with different names.

## Proposed agents

  -----------------------------------------------------------------------
  Agent                   Responsibility          Example tools
  ----------------------- ----------------------- -----------------------
  Pentest Analyst Agent   Explain imported scan   Nmap parser results,
                          findings and evidence   ZAP parser results,
                                                  finding search

  Vulnerability           Explain severity,       CVSS calculator, risk
  Assessment Agent        impact, prioritization, calculator,
                          and remediation         vulnerability lookup

  SOC Analyst Agent       Analyze normalized      Event search, detection
                          logs, alerts, and       results, event
                          suspicious activity     aggregator

  Threat Intelligence     Map supported evidence  MITRE lookup, technique
  Agent                   to MITRE ATT&CK         mapping, IOC analysis

  Incident Investigator   Build timelines and     Timeline builder,
  Agent                   explain event           correlation engine,
                          relationships           evidence search

  Response Advisor Agent  Suggest defensive       Response playbooks,
                          response and            remediation knowledge
                          remediation steps       base

  Security Report Agent   Produce a consolidated  Report generator,
                          report from verified    evidence formatter
                          results                 
  -----------------------------------------------------------------------

## Agent workflow

``` text
User Request
    |
Workflow Controller
    |
    +--> Pentest Analyst --> Vulnerability Assessment --+
    |                                                    |
    +--> SOC Analyst ------> Threat Intelligence --------+ 
                                                         |
                                                Red-to-Blue Engine
                                                         |
                                                Incident Investigator
                                                         |
                                                Response Advisor
                                                         |
                                                Security Report Agent
                                                         |
                                                    Final Report
```

### Agent contract

Each agent must define:

-   System instructions and permitted scope.
-   Pydantic input schema.
-   Pydantic output schema.
-   Explicit tool allowlist.
-   Maximum tool-call count and execution limits.
-   Error and timeout behavior.
-   Evidence references.
-   Execution status and audit record.
-   Human approval requirements where relevant.

### Example structured output

``` json
{
  "agent": "SOC Analyst",
  "status": "completed",
  "findings": [
    {
      "event_id": "EVT-104",
      "classification": "suspicious",
      "confidence": 0.91,
      "evidence": ["LOG-104", "LOG-108"]
    }
  ],
  "recommendations": [
    "Review repeated database error events"
  ]
}
```

The confidence value is an analytical estimate unless a separately
validated calibration method is implemented. It must not be presented as
a statistically calibrated probability by default.

### AI implementation decision

Initial implementation: - Python. - Groq SDK. - Pydantic structured
outputs. - A small custom orchestrator. - Explicit tool calling and
execution limits.

Consider LangGraph only if later workflows require complex branching,
durable state, or checkpointing. Avoid adding an orchestration framework
before there is a demonstrated need.

### AI fallback

When Groq is unavailable, rate-limited, or no API key is configured: -
Core parsers continue working. - Rule-based detection continues
working. - Correlation continues working. - Reports can be generated
from deterministic data. - AI-specific features display a clear
unavailable/demo state. - Never fabricate an AI result to make the demo
appear successful.

------------------------------------------------------------------------

# 6. Red-to-Blue Intelligence

This is the main differentiating feature. It must be implemented as a
deterministic, independently testable correlation engine, with AI used
as an investigation assistant.

## Example scenario

A ZAP report contains a SQL injection finding for an authorized test web
application. The SOC dataset contains repeated database errors and
suspicious HTTP request patterns for the same asset and relevant time
window.

The platform should: 1. Identify the vulnerability evidence. 2. Identify
relevant SOC events. 3. Check asset identity and context. 4. Compare
timestamps and time windows. 5. Compare available IP, host, user, and
request indicators. 6. Compare event patterns. 7. Map relevant evidence
to MITRE ATT&CK where justified. 8. Produce a correlation result with
evidence references. 9. State what is known, unknown, and not proven.
10. Recommend further defensive investigation.

**Critical distinction:** A vulnerability is not proof of exploitation.
A suspicious log is not automatically proof of successful compromise.

## Correlation outcome states

  -----------------------------------------------------------------------
  State                               Meaning
  ----------------------------------- -----------------------------------
  No Related Evidence                 No relevant evidence found in the
                                      imported data

  Potentially Related                 Contextual indicators are related
                                      but require investigation

  Corroborated Activity               Multiple independent evidence
                                      sources support suspicious activity

  Confirmed Exploitation              Direct, sufficiently reliable
                                      evidence supports exploitation,
                                      subject to review
  -----------------------------------------------------------------------

Do not assign `Confirmed Exploitation` based only on a vulnerability
finding, a single generic error, or an AI-generated claim.

## Correlation stages

1.  Asset matching.
2.  Time-window matching.
3.  IP, host, and user matching.
4.  Event-pattern matching.
5.  MITRE technique matching.
6.  Evidence scoring.
7.  Uncertainty assessment.
8.  Human review where necessary.
9.  Correlation report generation.

The scoring model must be transparent, documented, and tested. Avoid
treating a heuristic score as a probability.

## Detection Coverage Analysis

For each relevant vulnerability or attack technique, identify whether
the imported detection rules and available log sources provide coverage.

Example: - 10 relevant findings. - 6 have a mapped detection rule and
suitable log source. - 4 have no demonstrated coverage.

The report should state that coverage is based on the imported rules and
data sources, not on every possible control in the real environment.

------------------------------------------------------------------------

# 7. Technology Stack

Choose a small, stable stack. Verify current free-plan limits and
compatibility before depending on a hosted service.

## Core development

  Technology       Purpose                    Priority
  ---------------- -------------------------- ----------------------
  Python 3.12      Main language              Required
  Streamlit        Application UI             Required
  Pandas           Data processing            Required
  Pydantic         Schemas and validation     Required
  Plotly           Charts and visualization   Required
  Pytest           Automated testing          Required
  Ruff             Linting and formatting     Recommended
  Git and GitHub   Version control            Required
  SQLAlchemy       Database abstraction       Optional/Recommended

## Cybersecurity knowledge and formats

  -----------------------------------------------------------------------
  Tool or standard                    Purpose
  ----------------------------------- -----------------------------------
  Nmap                                External authorized network
                                      scanning; import XML output

  OWASP ZAP                           External authorized web assessment;
                                      import supported reports

  CVSS                                Vulnerability severity assessment

  MITRE ATT&CK                        Tactics and techniques knowledge
                                      base

  Sigma                               Detection rule format/inspiration

  OWASP Top 10                        Web application security reference

  STIX                                Structured threat intelligence data
  -----------------------------------------------------------------------

Nmap and ZAP are not run as scanning services inside Streamlit Cloud.
Their reports are produced in an authorized external environment and
imported.

## AI and LLM

  Technology             Purpose
  ---------------------- -----------------------------
  Groq API               Primary hosted LLM provider
  Pydantic               Structured agent outputs
  Custom Orchestrator    Agent workflow control
  Prompt Templates       Agent-specific instructions
  MITRE Knowledge Base   Grounded threat context

Use an LLM provider interface so that the provider can be changed
without modifying business logic.

## Database and storage

  Technology                Purpose
  ------------------------- -------------------------------------
  SQLite                    Local development and tests
  PostgreSQL                Optional persistent hosted database
  Supabase                  Possible hosted PostgreSQL option
  Streamlit Session State   Temporary UI state only
  JSON/CSV                  Import and export formats

The MVP may use demo data and temporary sessions. Add hosted persistence
only when required. Do not rely on Streamlit Cloud's local filesystem
for durable data.

## Development and deployment

  Tool                        Purpose
  --------------------------- ---------------------------
  VS Code                     IDE
  Cursor                      AI-assisted coding option
  GitHub                      Source repository
  Streamlit Community Cloud   Target deployment
  GitHub Actions              CI testing
  Streamlit Secrets           API credentials

------------------------------------------------------------------------

# 8. Vibe Coding Tools and Workflow

Recommended setup: - One primary coding environment: Cursor or VS
Code. - One coding agent at a time modifying the repository. - ChatGPT
or another assistant for planning, review, debugging, and prompt
preparation. - Git commits after each stable feature. - Automated tests
before accepting generated code.

Avoid allowing multiple coding agents to modify the same files
concurrently.

## Vibe coding loop

``` text
Read project specification
        |
Define one small feature
        |
Inspect current code
        |
Plan affected files
        |
Implement limited changes
        |
Run tests
        |
All tests pass?
    |             |
   No            Yes
    |             |
Fix and retest   Security and architecture review
                  |
                Git commit
                  |
             Update documentation
                  |
             Next feature
```

------------------------------------------------------------------------

# 9. Fourteen-Phase Implementation Roadmap

Estimated duration: **28 calendar days (4 weeks)** for one highly focused developer using AI coding assistance, with approximately **7--9 productive hours per day**. This is an aggressive delivery plan, not a guarantee. It preserves all 14 phases, all 12 functional modules, the seven specialized agents, the Red-to-Blue Intelligence workflow, security controls, testing, and deployment.

The schedule is compressed by overlapping compatible workstreams, reusing shared schemas and services, building one integrated application rather than separate prototypes, and testing continuously. It is **not** compressed by removing evidence traceability, security validation, tests, or required project functionality. If the daily time commitment is materially lower, extend the calendar rather than skipping quality gates.

## Phase 0 --- Project Definition and Planning

**Target:** Day 1

Tasks: - Confirm project name and scope. - Define functional
requirements. - Define non-functional requirements. - Define user
workflows. - Define module boundaries. - Separate MVP and advanced
features. - Document authorization and security boundaries. - Define
measurable acceptance criteria.

Deliverables: - `PROJECT_SPECIFICATION.md` - `FEATURE_BACKLOG.md` -
`ACCEPTANCE_CRITERIA.md` - `PROJECT_ROADMAP.md`

Exit criteria: Every MVP feature has a clear description, input, output,
and testable acceptance criteria.

## Phase 1 --- Development Environment and Repository

**Target:** Days 1--2

Tasks: - Create GitHub repository. - Set up Python environment. - Set up
VS Code or Cursor. - Install Streamlit and core dependencies. -
Configure Pytest and Ruff. - Create requirements file. - Configure
`.gitignore`. - Add safe secrets example. - Configure GitHub Actions.

Deliverable: A clean repository that runs locally and passes an initial
test.

## Phase 2 --- Architecture and Data Models

**Target:** Days 2--4

Tasks: - Document layered architecture. - Design database schema. -
Define Pydantic models. - Define internal service interfaces. - Define
normalized Finding schema. - Define normalized Security Event schema. -
Define Alert and Incident schemas. - Define evidence-reference system. -
Add validation tests.

Deliverables: - `architecture.md` - `database_schema.md` - `models/` -
`schemas/`

Exit criteria: Core schemas validate expected data and reject malformed
inputs.

## Phase 3 --- UI/UX and Dashboard Foundation

**Target:** Days 3--6

Tasks: - Create a consistent cybersecurity visual theme. - Build sidebar
navigation. - Build dashboard layout. - Create module page shells. -
Create tables, charts, filters, and upload interfaces. - Add loading,
empty, success, and error states. - Use clearly labeled mock data only
during UI prototyping.

Suggested pages: 1. Overview. 2. Projects. 3. Assets. 4. Pentest. 5.
Vulnerabilities. 6. SOC Logs. 7. Threat Detection. 8. Alerts. 9.
Incidents. 10. MITRE Intelligence. 11. Red-to-Blue. 12. AI Agents. 13.
Reports. 14. Settings.

Deliverable: Navigable UI using clearly labeled mock data, with no claim
that the underlying engines are complete.

## Phase 4 --- Project and Asset Management

**Target:** Days 5--7

Tasks: - Create, edit, and delete projects. - Register assets. -
Classify asset types and criticality. - Record authorized scope. - Store
asset metadata. - Associate imported scans with projects and assets. -
Track scan/import history.

Deliverable: Functional project and asset management.

## Phase 5 --- Pentest Import Engine

**Target:** Days 7--11

Tasks: - Implement Nmap XML parser. - Implement supported OWASP ZAP
report adapter. - Implement CSV and generic JSON import. - Validate
XML/JSON structures. - Extract hosts, ports, and services when
present. - Extract web findings. - Normalize results into common
schemas. - Detect duplicate findings. - Preserve source references and
evidence. - Display import summary and validation errors.

Deliverable: Tested import engine using real sample reports generated in
an authorized external lab.

## Phase 6 --- Vulnerability Management and Risk Engine

**Target:** Days 9--13

Tasks: - Classify vulnerabilities. - Identify CVEs only when supported
by evidence. - Handle supported CVSS versions and metrics. - Classify
severity. - Incorporate asset criticality transparently. - Prioritize
findings. - Detect duplicate findings. - Add remediation references. -
Track vulnerability status and lifecycle. - Build vulnerability
dashboard.

Deliverable: Deterministic, explainable vulnerability assessment engine
with source traceability.

## Phase 7 --- SOC Log Ingestion and Normalization

**Target:** Days 10--14

Tasks: - Import CSV logs. - Import JSON logs. - Provide field mapping. -
Normalize timestamps and time zones. - Extract available IP, host, and
user fields. - Classify event types. - Clean supported fields. - Handle
invalid records. - Process data in batches. - Detect duplicate events.

Deliverable: A normalized event pipeline for supported log formats.

## Phase 8 --- Threat Detection Engine

**Target:** Days 13--17

Initial detection use cases: - Repeated failed logins. - Brute-force
indicators. - Suspicious HTTP activity. - SQL injection indicators in
logs. - Port-scan indicators in imported logs. - Unusual access
patterns. - Suspicious IP activity.

Tasks: - Build a rule schema. - Implement deterministic detection
rules. - Support Sigma-inspired rules where feasible. - Generate alerts
with evidence. - Record the rule responsible for each alert. - Test
false-positive and edge cases.

Deliverable: Explainable detection engine that can replay the same input
and reproduce its results.

Start with deterministic rules. Add anomaly detection as an advanced
feature only after the rule-based engine is reliable.

## Phase 9 --- Alert and Incident Management

**Target:** Days 15--18

Tasks: - Assign alert severity. - Prioritize alerts. - Group related
alerts. - Create incidents. - Manage incident status. - Associate
evidence. - Build incident timelines. - Support investigation notes. -
Resolve incidents. - Maintain audit history.

Deliverable: End-to-end workflow from event to alert to incident.

## Phase 10 --- MITRE ATT&CK Intelligence

**Target:** Days 16--19

Tasks: - Import an appropriate ATT&CK dataset. - Use STIX data where
appropriate. - Extract tactics and techniques. - Build mapping
services. - Map detection rules where justified. - Add vulnerability
context mapping where supported. - Build detection coverage matrix. -
Add technique search. - Visualize supported mappings.

Deliverable: Searchable MITRE knowledge base with traceable mappings and
dataset version/source information.

## Phase 11 --- Red-to-Blue Intelligence Engine

**Target:** Days 18--22

Tasks: - Correlate vulnerabilities with logs. - Match assets. - Compare
time windows. - Compare IP, host, and user indicators. - Compare event
patterns. - Use MITRE context where justified. - Implement transparent
evidence scoring. - Assess exploitation evidence carefully. - Analyze
detection coverage. - Generate correlation reports.

Deliverable: Independently tested Red-to-Blue workflow that
distinguishes vulnerability evidence from attack evidence.

## Phase 12 --- Agentic AI Integration

**Target:** Days 20--25

Tasks: - Implement Groq provider interface. - Configure structured
outputs. - Build agent controller and orchestrator. - Implement Pentest
Analyst Agent. - Implement Vulnerability Assessment Agent. - Implement
SOC Analyst Agent. - Implement Threat Intelligence Agent. - Implement
Incident Investigator Agent. - Implement Response Advisor Agent. -
Implement Security Report Agent. - Add controlled tool calling. - Record
agent execution history. - Add human review/approval points. - Handle
rate limits, timeouts, and failures. - Implement Demo Mode without an
API key.

Deliverable: Specialized agents that use actual application tools and
produce evidence-backed outputs.

## Phase 13 --- Reports, Security, Testing, and Deployment

**Target:** Days 24--28

Tasks: - Build executive summary. - Build technical pentest report. -
Build SOC incident report. - Build Red-to-Blue report. - Export PDF,
CSV, and JSON. - Review upload security. - Review prompt-injection
protection. - Protect API secrets. - Run unit, integration, security,
and end-to-end tests. - Test resource usage. - Deploy to Streamlit
Community Cloud. - Test all essential workflows from the deployed URL.

Deliverable: Tested, documented, deployed graduation-project release.

------------------------------------------------------------------------

## 9.1. Accelerated 28-Day Execution Schedule

The following schedule is the single source of truth for execution. Tasks shown on overlapping days are deliberately coordinated: for example, UI work can continue while a parser is being tested, provided both use the agreed data contracts. Do not start dependent integration before the relevant schema or service contract is stable.

| Days | Main focus | Required outcome / checkpoint |
|---|---|---|
| 1 | Phase 0: scope, requirements, backlog, acceptance criteria; create repository | Project specification and prioritized backlog approved; Git repository runs |
| 2 | Phase 1 completion + Phase 2: environment, dependencies, architecture, initial models | App starts locally; lint/test commands work; core schemas drafted |
| 3--4 | Phase 2 completion + Phase 3 UI foundation | Validated Finding, Event, Alert, Incident, Asset, and Evidence models; navigable Streamlit shell |
| 5--6 | Phase 3 completion + Phase 4 project/asset workflows | Dashboard, navigation, project and asset CRUD, authorization scope and import history |
| 7 | Phase 4 integration + Phase 5 Nmap XML adapter | Foundation release checkpoint; first real authorized Nmap sample imports |
| 8--9 | Phase 5: ZAP, CSV, JSON adapters; validation and deduplication | Supported import formats normalize to common schemas with source evidence |
| 10--11 | Phase 5 completion + Phase 6 vulnerability/risk engine | Parser tests pass; severity, CVSS handling, asset criticality, prioritization and lifecycle work |
| 12--13 | Phase 6 completion + Phase 7 SOC ingestion | Vulnerability views and risk explanations work; CSV/JSON logs map and normalize |
| 14 | Phase 7 completion + integration checkpoint | Batch processing, timestamp handling, invalid-row reporting and duplicate handling tested |
| 15--16 | Phase 8 detection rules + Phase 9 alert/incident foundation | Initial detection use cases generate reproducible alerts with rule and event evidence |
| 17--18 | Phase 9 completion + Phase 10 MITRE ATT&CK mappings | Alert-to-incident workflow, timelines, notes, status and supported ATT&CK mappings |
| 19 | Phase 10 completion + Security Engines release gate | Detection coverage view and searchable technique mapping; deterministic engines pass integration tests |
| 20--21 | Phase 11 Red-to-Blue correlation engine | Asset/time/IP/host/event correlation, transparent evidence scoring and coverage gaps |
| 22 | Phase 11 validation + AI orchestration foundation | Correlation distinguishes vulnerability evidence from attack evidence; agent tool contracts fixed |
| 23--24 | Phase 12: Groq provider, structured outputs, core agents | Pentest, Vulnerability, SOC, Threat Intelligence and Incident Investigator agents call real application tools |
| 25 | Phase 12 completion: Response Advisor, Report Agent, Demo Mode, guardrails | All seven agents integrated; human review, timeouts, rate limits and no-key fallback tested |
| 26 | Phase 13: reports, audit, upload and prompt-injection security review | PDF/CSV/JSON exports; evidence-backed reports; secrets and untrusted-upload checks |
| 27 | Phase 13: full regression, integration, end-to-end and resource tests | Critical user journeys pass from clean data/import through report generation |
| 28 | Phase 13: deploy and verify Streamlit Community Cloud Free | Deployed URL verified; demo dataset and final presentation workflow ready |

### Daily work rhythm

Use this repeatable cadence to avoid accumulating integration problems:

1. **First 20--30 minutes:** review the day's acceptance criteria and inspect the current repository state.
2. **Main implementation block:** implement one vertical feature end-to-end (model/service/UI/tests), not disconnected code fragments.
3. **Integration block:** connect the feature to the existing workflow and verify data contracts.
4. **Quality block:** run targeted tests, the full relevant test suite, Ruff, and a manual UI smoke test.
5. **Closeout:** fix or document failures, update the roadmap, and commit only a stable state.

### Parallel workstreams (even with one developer)

- **Workstream A -- Product/UI:** Streamlit pages, navigation, forms, tables, filters, charts and report presentation.
- **Workstream B -- Security engines:** parsers, normalization, risk scoring, detection, incident logic and correlation.
- **Workstream C -- Intelligence/AI:** MITRE mappings, agent tools, orchestration, structured outputs and guardrails.
- **Workstream D -- Quality/release:** fixtures, tests, security review, documentation and deployment checks.

For a solo developer, these are alternating workstreams, not a claim that four tasks can be implemented simultaneously. AI coding assistance can accelerate scaffolding and repetitive tests, but every generated change must be reviewed and executed locally. If teammates are available, assign independent workstreams only after agreeing on schemas and interfaces.

### What is accelerated -- and what is not

**Accelerated:** planning is time-boxed; UI shells are created early; shared models are agreed before parallel implementation; import adapters share a normalization layer; detection rules use a common rule interface; agents reuse existing deterministic services; testing happens every day.

**Not reduced:** the 12 functional modules, seven agents, supported input formats, evidence references, deterministic risk and detection logic, Red-to-Blue correlation, human review, upload safety, secret handling, regression testing, and actual Cloud deployment verification.

**Practical quality boundary:** the 28-day target is a complete, coherent, graduation-ready implementation of the defined scope. It should not be described as an enterprise-grade SIEM, a production penetration-testing scanner, or a continuously monitoring SOC. The Cloud app analyzes imported evidence and reports; it does not execute scans or exploit systems.

### Mandatory release gates

- **Day 7:** application foundation and project/asset workflows operate end-to-end.
- **Day 14:** pentest imports, vulnerability analysis and SOC normalization pass tests.
- **Day 19:** detection, incident management and MITRE workflows operate without an LLM.
- **Day 25:** Red-to-Blue correlation and all seven agents operate with evidence and safe fallbacks.
- **Day 28:** reports, security checks, regression suite and deployed Cloud workflow are verified.

If a gate fails, fix the blocker before moving forward. Do not hide incomplete functionality behind mock data or mark a feature complete because its page exists.

---

# 10. MVP Versus Final Product

Build a working MVP before adding advanced features.

  Feature                  MVP                     Final
  ------------------------ ----------------------- ----------------------
  Project Management       Yes                     Yes
  Asset Management         Yes                     Yes
  Nmap XML Import          Yes                     Yes
  ZAP Report Import        Yes                     Yes
  Vulnerability Analysis   Basic                   Advanced
  CSV/JSON Log Analysis    Yes                     Yes
  Rule-Based Detection     Yes                     Expanded
  Incident Timeline        Basic                   Advanced
  MITRE Mapping            Basic                   Advanced
  Red-to-Blue              Basic                   Advanced
  AI Agents                2--3 essential agents   7 specialized agents
  Detection Coverage       Basic                   Advanced
  Reports                  Basic                   Professional
  Persistent Database      Optional                Configurable
  Advanced Analytics       No                      Optional

### MVP acceptance workflow

A user must be able to: 1. Create a project. 2. Register an authorized
asset. 3. Import a Pentest report. 4. View normalized findings and
severity. 5. Import security logs. 6. Run detection rules. 7. View
alerts and evidence. 8. Run basic Red-to-Blue correlation. 9. Obtain
AI-assisted analysis when the LLM is available. 10. Export a report.

The MVP must still work without an API key, using deterministic
functionality and a clearly labeled Demo Mode.

------------------------------------------------------------------------

# 11. Recommended Repository Structure

``` text
CyberSentinel-AI/
|
|-- app.py
|-- requirements.txt
|-- README.md
|-- .gitignore
|-- .env.example
|
|-- .streamlit/
|   |-- config.toml
|   |-- secrets.toml.example
|
|-- config/
|   |-- settings.py
|   |-- constants.py
|
|-- core/
|   |-- models/
|   |-- schemas/
|   |-- exceptions.py
|   |-- validators.py
|   |-- security.py
|
|-- modules/
|   |-- projects/
|   |-- assets/
|   |-- pentest/
|   |   |-- parsers/
|   |   |-- normalizers/
|   |   |-- services/
|   |-- vulnerabilities/
|   |-- soc/
|   |   |-- ingestion/
|   |   |-- normalization/
|   |   |-- detection/
|   |-- alerts/
|   |-- incidents/
|   |-- mitre/
|   |-- correlation/
|   |-- agents/
|   |-- reports/
|
|-- agents/
|   |-- base_agent.py
|   |-- orchestrator.py
|   |-- pentest_agent.py
|   |-- vulnerability_agent.py
|   |-- soc_agent.py
|   |-- threat_agent.py
|   |-- investigator_agent.py
|   |-- response_agent.py
|   |-- report_agent.py
|
|-- integrations/
|   |-- groq/
|   |-- mitre/
|   |-- storage/
|
|-- database/
|   |-- models.py
|   |-- repository.py
|   |-- migrations/
|
|-- ui/
|   |-- components/
|   |-- pages/
|   |-- theme/
|   |-- charts/
|
|-- data/
|   |-- demo/
|   |-- rules/
|   |-- samples/
|
|-- tests/
|   |-- unit/
|   |-- integration/
|   |-- security/
|   |-- e2e/
|
|-- docs/
    |-- architecture.md
    |-- database_schema.md
    |-- workflows.md
    |-- deployment.md
```

Only public, synthetic, or appropriately sanitized demo data should be
committed. Never commit real customer reports, credentials, secrets, or
sensitive logs.

------------------------------------------------------------------------

# 12. Database and Core Data Models

Initial entities:

  Entity           Important fields
  ---------------- ------------------------------------------------------
  Project          id, name, description, created_at
  Asset            id, project_id, name, type, criticality
  Scan             id, asset_id, source, scan_date
  Vulnerability    id, asset_id, title, severity, cvss
  Evidence         id, source_id, type, timestamp, content_hash
  SecurityEvent    id, timestamp, source_ip, destination_ip, event_type
  DetectionRule    id, rule_name, conditions, severity
  Alert            id, event_id, rule_id, severity, status
  Incident         id, title, severity, status, created_at
  MITRETechnique   technique_id, name, tactic
  Correlation      id, vulnerability_id, event_ids, status
  AgentExecution   id, agent_name, status, input_ref, output
  Report           id, project_id, report_type, created_at
  AuditLog         id, action, actor, timestamp

### Evidence traceability

Every security conclusion should be traceable to its source.

Example:

``` text
Vulnerability VUL-001
  Source: Imported ZAP Report
  Evidence: EV-001
  Asset: ASSET-001
  Finding reference: Original report location

SOC Alert ALT-001
  Source: Imported Web Server Log
  Evidence: EV-019
  Rule: RULE-005
  Related events: EVT-104, EVT-108
```

Use stable IDs, source filenames or source references, timestamps, and
content hashes where appropriate. Do not store sensitive raw content in
audit records unnecessarily.

------------------------------------------------------------------------

# 13. Security and Reliability Requirements

## File upload security

All uploaded files are untrusted.

Required controls: - Enforce file size limits. - Allow only supported
formats. - Validate actual content, not just file extensions. - Protect
XML parsing against XXE. - Limit decompression size and expansion ratio
if compressed files are supported. - Never execute uploaded files or
embedded scripts. - Handle malformed XML and JSON safely. - Limit row
counts and process in batches. - Sanitize sensitive information before
sending data to an LLM. - Avoid logging raw credentials, tokens, or
sensitive records.

## AI security

  -----------------------------------------------------------------------
  Threat                              Mitigation
  ----------------------------------- -----------------------------------
  Prompt injection                    Treat logs and reports as data,
                                      never as instructions

  Hallucination                       Require evidence IDs and validate
                                      claims

  Unauthorized actions                No autonomous external or offensive
                                      actions

  Secret leakage                      Keep secrets outside prompts and
                                      logs

  Excessive tool calls                Limit calls, time, and output size

  False positives                     Compare AI interpretation with
                                      deterministic rules

  Missing evidence                    Return an explicit
                                      insufficient-evidence state
  -----------------------------------------------------------------------

## Deployment security

1.  Store Groq API keys in Streamlit Secrets.
2.  Never commit secrets to GitHub.
3.  Separate local and cloud configuration.
4.  Never execute shell commands derived from user input.
5.  Do not open ports or expose scanning services.
6.  Do not run scanners in Cloud.
7.  Do not rely on local filesystem persistence.
8.  Do not depend on background workers.
9.  Avoid sensitive data in application logs.
10. Provide a functional no-LLM Demo Mode.

## Reliability

-   Handle API timeouts and rate limits.
-   Retry only when safe and within a defined limit.
-   Avoid unbounded loops and tool calls.
-   Provide clear error messages.
-   Keep deterministic features independent of LLM availability.
-   Test application restart and session expiry behavior.
-   Monitor memory use and processing time.
-   Pin and verify dependency versions.

------------------------------------------------------------------------

# 14. Testing Strategy and Acceptance Gates

A phase is not complete merely because its page renders.

## Seven testing gates

  -----------------------------------------------------------------------
  Gate                                Testing focus
  ----------------------------------- -----------------------------------
  Gate 1                              Unit tests for parsers, functions,
                                      schemas, and rules

  Gate 2                              Integration tests between Pentest,
                                      SOC, MITRE, and correlation

  Gate 3                              AI tests for structured output,
                                      tool calling, and provider failures

  Gate 4                              Security tests for malicious files,
                                      prompt injection, XML attacks, and
                                      sensitive data

  Gate 5                              Performance tests for different
                                      file sizes, memory, and processing
                                      time

  Gate 6                              End-to-end tests for complete user
                                      workflows

  Gate 7                              Cloud acceptance tests against the
                                      actual deployed application
  -----------------------------------------------------------------------

## Essential test cases

  Test case                            Expected result
  ------------------------------------ -----------------------------------------------
  Valid Nmap XML                       Successful import
  Invalid XML                          Safe validation error
  Valid ZAP report                     Correct normalized findings
  Duplicate findings                   Deduplicated or clearly grouped
  Valid CSV logs                       Successful ingestion
  Missing timestamp                    Explicit handling or rejection
  Invalid IP                           Validation error or documented treatment
  Suspicious login sequence            Expected alert generated
  Related vulnerability and logs       Correlation with evidence
  Vulnerability without SOC evidence   No exploitation claim
  Groq unavailable                     Deterministic functionality remains available
  Prompt injection in logs             No unauthorized tool execution
  Large file                           Controlled processing or safe rejection
  App restart                          No false persistence assumptions

## Final acceptance criteria

-   All required unit tests pass.
-   Integration tests pass.
-   No known unmitigated critical security issue remains.
-   Every alert references a rule or detection evidence.
-   Every vulnerability references its source.
-   Every correlation is traceable to supporting evidence.
-   AI cannot execute offensive commands.
-   Demo Mode works without an API key.
-   Essential workflows work on the deployed Cloud app.
-   Reports can be exported and their claims traced to evidence.

------------------------------------------------------------------------

# 15. Final Graduation Demonstration

## Scenario: Simulated Web Application Attack Investigation

Use an authorized local lab or synthetic test data. Export reports and
import them into the Cloud application.

### Demo workflow

1.  Create a project named `Web Application Security Assessment`.
2.  Register the test asset and its authorized scope.
3.  Import Nmap XML and a ZAP report.
4.  Review vulnerabilities, severity, and source evidence.
5.  Import web server and authentication logs.
6.  Run suspicious activity detection.
7.  Review generated alerts.
8.  Map supported evidence to MITRE ATT&CK.
9.  Run Red-to-Blue correlation.
10. Execute AI-assisted investigation.
11. Review the evidence and recommendations.
12. Generate the final report.

### Final report contents

1.  Executive Summary.
2.  Project and Asset Information.
3.  Pentest Findings.
4.  Vulnerability Severity and Risk.
5.  SOC Alerts.
6.  Incident Timeline.
7.  MITRE ATT&CK Mapping.
8.  Red-to-Blue Correlation.
9.  Detection Coverage.
10. AI Investigation Results.
11. Remediation Recommendations.
12. Evidence Appendix.

The demonstration must show a connected workflow, not merely a
collection of unrelated pages.

------------------------------------------------------------------------

# 16. Vibe Coding Master Prompt

Use this as the initial instruction for the coding agent.

``` text
# CyberSentinel AI — Master Development Instructions

You are the lead software architect and senior Python engineer responsible for developing CyberSentinel AI.

PROJECT IDENTITY
Project Name: CyberSentinel AI
Project Type: AI-Powered Penetration Testing & SOC Analysis Platform.
Deployment Target: Streamlit Community Cloud Free.

CORE DOMAINS
1. Authorized Penetration Testing Results Analysis.
2. SOC Log Analysis.
3. Agentic AI for Security Analysis.
4. Red-to-Blue Intelligence and Evidence Correlation.

CORE STACK
- Python 3.12
- Streamlit
- Pandas
- Pydantic
- Plotly
- Groq API
- SQLite locally
- Optional PostgreSQL for hosted persistence
- Pytest
- Ruff

CRITICAL DEPLOYMENT CONSTRAINTS
The application MUST be compatible with Streamlit Community Cloud Free.

NEVER depend on:
- Running Nmap or OWASP ZAP inside Streamlit Cloud.
- Opening network ports.
- Privileged processes.
- Persistent background workers.
- Local filesystem persistence.
- Long-running scanning services.
- Automatic vulnerability exploitation.

Pentest results must be generated in an authorized external environment and imported as files.

The application must have a functional Demo Mode without an LLM API key.

ENGINEERING RULES
1. Inspect the existing repository before modifying anything.
2. Never rewrite the entire project for one feature.
3. Preserve existing working functionality.
4. Follow the established architecture.
5. Separate UI, business logic, data access, and AI orchestration.
6. Use typed functions and Pydantic schemas.
7. Validate all external inputs.
8. Treat uploaded reports and logs as untrusted data.
9. Never execute uploaded content.
10. Use evidence-based security conclusions.
11. Never claim exploitation without sufficient direct evidence.
12. Keep AI outputs separate from deterministic findings.
13. Add unit tests for every new business-logic feature.
14. Add integration tests for cross-module workflows.
15. Keep dependencies minimal.
16. Never expose API keys or sensitive data.
17. Document important architectural decisions.

WORKFLOW FOR EVERY FEATURE
1. Inspect relevant existing files.
2. Explain the implementation plan.
3. Identify affected files.
4. Implement only the requested feature.
5. Add and run tests.
6. Fix introduced failures.
7. Review security and deployment compatibility.
8. Summarize changed files and test results.
9. Document remaining limitations.

DELIVERY STANDARD
The application must be modular, testable, secure by design, evidence-based, cloud-compatible, demonstrable without paid services, documented, and reproducible.

Do not implement all modules at once.
Wait for a specific implementation task and work incrementally.
```

------------------------------------------------------------------------

# 17. Feature Implementation Prompt

Use for every new feature.

``` text
Implement the following feature in CyberSentinel AI.

FEATURE: [FEATURE NAME]
PROJECT PHASE: [PHASE NUMBER]

OBJECTIVE:
[Describe expected functionality]

REQUIREMENTS:
- Follow the existing architecture.
- Inspect existing code before modifying it.
- Reuse existing models and services.
- Do not duplicate business logic.
- Keep UI and business logic separate.
- Validate all inputs.
- Add appropriate error handling.
- Ensure Streamlit Community Cloud Free compatibility.
- Do not add unnecessary dependencies.

IMPLEMENTATION:
1. Analyze the current implementation.
2. Identify exact files to modify.
3. Describe the implementation plan.
4. Implement the feature.
5. Add unit tests.
6. Add integration tests where applicable.
7. Run relevant tests.
8. Fix regressions.
9. Update documentation.

ACCEPTANCE CRITERIA:
[Insert measurable conditions]

SECURITY REQUIREMENTS:
- Treat external data as untrusted.
- Do not execute uploaded content.
- Do not expose secrets.
- Do not make unauthorized network requests.
- Do not claim unsupported security conclusions.

DELIVERABLE:
A fully implemented, tested, documented feature integrated with CyberSentinel AI.

Do not implement unrelated features.
```

------------------------------------------------------------------------

# 18. Debugging Prompt

``` text
You are debugging an existing CyberSentinel AI implementation.

BUG:
[Paste exact error or describe behavior]

EXPECTED BEHAVIOR:
[Describe expected behavior]

TASK:
1. Reproduce and understand the error.
2. Inspect relevant source files.
3. Identify the root cause.
4. Explain the cause briefly.
5. Fix the smallest possible set of files.
6. Preserve existing functionality.
7. Add a regression test.
8. Run relevant tests.
9. Check Streamlit Cloud compatibility.
10. Summarize changes and verification results.

IMPORTANT:
- Do not rewrite unrelated modules.
- Do not hide exceptions with broad try/except blocks.
- Do not report success without actual test results.
```

------------------------------------------------------------------------

# 19. Code Review Prompt

``` text
Perform a professional code review of the current CyberSentinel AI implementation.

Review:
1. Architecture and modularity.
2. Python code quality.
3. Data validation.
4. Error handling.
5. Security vulnerabilities.
6. AI hallucination and prompt injection risks.
7. Evidence traceability.
8. Database consistency.
9. Performance and memory use.
10. Streamlit Community Cloud Free compatibility.
11. Test coverage.
12. Unnecessary dependencies.

Classify findings as:
- Critical
- High
- Medium
- Low
- Informational

For every finding, provide:
- Affected file.
- Exact problem.
- Potential impact.
- Recommended fix.
- Verification test.

Do not change code during the review.
Return a prioritized review report first.
```

------------------------------------------------------------------------

# 20. Official Documentation and References

Use official documentation as the primary source for implementation
details. Recheck current service limits, API behavior, and free-plan
availability before relying on them.

  ------------------------------------------------------------------------------------------------
  Area                                Official reference
  ----------------------------------- ------------------------------------------------------------
  Streamlit                           https://docs.streamlit.io/

  Streamlit Community Cloud           https://docs.streamlit.io/deploy/streamlit-community-cloud

  Python                              https://docs.python.org/3/

  Pydantic                            https://docs.pydantic.dev/

  Groq API                            https://console.groq.com/docs/overview

  Groq Rate Limits                    https://console.groq.com/docs/rate-limits

  Nmap XML Output                     https://nmap.org/book/output-formats-xml-output.html

  OWASP ZAP                           https://www.zaproxy.org/docs/

  OWASP Top 10                        https://owasp.org/www-project-top-ten/

  CVSS v4.0                           https://www.first.org/cvss/v4.0/

  MITRE ATT&CK                        https://attack.mitre.org/

  ATT&CK STIX                         https://attack.mitre.org/resources/working-with-attack/

  Sigma                               https://sigmahq.io/

  Pytest                              https://docs.pytest.org/

  GitHub Actions                      https://docs.github.com/en/actions
  ------------------------------------------------------------------------------------------------

------------------------------------------------------------------------

# 21. Four Main Releases

Organize the same 14 phases into four accelerated weekly releases. Workstreams overlap where dependencies allow, but each phase must still satisfy its exit criteria.

## Release 1 --- Foundation (Days 1--7)

**Phases 0--4**

-   Project specification.
-   Repository and environment.
-   Architecture and data models.
-   UI foundation.
-   Projects and assets.

**Outcome:** A structured application with working project management.

## Release 2 --- Security Engines (Days 7--19)

**Phases 5--10**

-   Pentest import.
-   Vulnerability analysis.
-   SOC ingestion.
-   Threat detection.
-   Alerts and incidents.
-   MITRE intelligence.

**Outcome:** Functional security engines that work without AI.

## Release 3 --- Intelligence and AI (Days 18--25)

**Phases 11--12**

-   Red-to-Blue correlation.
-   Specialized AI agents.
-   Investigation and response recommendations.
-   Evidence-backed AI reports.

**Outcome:** The core differentiator and intelligent analysis layer.

## Release 4 --- Final Product (Days 24--28)

**Phase 13**

-   Reports.
-   Security hardening.
-   Testing.
-   Cloud deployment.
-   Final acceptance.

**Outcome:** A deployed and demonstrable graduation project.

------------------------------------------------------------------------

# 22. Project Rules and Definition of Done

These rules apply throughout development:

1.  Do not move to the next phase until the current phase passes its
    tests.
2.  Do not let AI change the architecture without review.
3.  Never present mock data as real findings.
4.  Do not add a dependency without a clear need.
5.  Every module must have tests.
6.  Every agent must have defined tools, limits, and permissions.
7.  Every security conclusion must reference evidence.
8.  Do not call the project complete before testing the actual Cloud
    deployment.
9.  Commit each stable feature to Git.
10. Maintain a working version throughout development.
11. Document known limitations.
12. Keep the application useful when the LLM provider is unavailable.

A feature is complete only when: - Its acceptance criteria are met. -
Tests pass. - Security implications are reviewed. - Cloud compatibility
is checked. - Documentation is updated. - The change is committed.

------------------------------------------------------------------------

# 23. Final Project Summary

  Item                  Decision
  --------------------- ---------------------------------
  Project               CyberSentinel AI
  Type                  Cybersecurity Software Platform
  Frontend              Streamlit
  Core Logic            Python
  AI Provider           Groq
  Agent Architecture    Custom Multi-Agent Orchestrator
  Database              SQLite / Optional PostgreSQL
  Pentest               External scan report import
  SOC                   CSV / JSON log analysis
  Threat Intelligence   MITRE ATT&CK
  Risk Assessment       CVSS
  Deployment            Streamlit Community Cloud Free
  Development           Incremental Vibe Coding
  Timeline              28 days (4 weeks)
  Implementation        14 phases
  Releases              4

**Core differentiator:** Red-to-Blue Intelligence --- evidence-based
correlation between penetration-testing findings and SOC security
events.

**Scope commitment:** The 28-day plan changes sequencing and work cadence, not the agreed feature set. All 14 phases and 12 functional modules remain in scope.

**Final engineering decision:** Build the deterministic security engines
first. Add AI as an intelligent layer that uses those engines. If Groq
becomes unavailable, the platform must still import reports, analyze
logs, detect events, correlate evidence, and generate deterministic
reports.

------------------------------------------------------------------------

## Immediate Next Step

Start Day 1 with Phase 0. Create the GitHub repository and the four
foundational planning documents, then follow the 28-day schedule and its release gates:

1.  `PROJECT_SPECIFICATION.md`
2.  `FEATURE_BACKLOG.md`
3.  `ACCEPTANCE_CRITERIA.md`
4.  `PROJECT_ROADMAP.md`

Then proceed one feature at a time, using the master, implementation,
debugging, and code-review prompts in this blueprint.
