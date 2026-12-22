# Architecture

CyberSentinel is a synchronous, session-scoped Streamlit application. The UI coordinates typed services; pure parsers and deterministic engines handle untrusted imports and evidence. Repositories are in-memory and scoped to the current Streamlit session.

## Layers

```mermaid
flowchart TD
    Browser[Browser] --> UI[Streamlit pages and components]
    UI --> Services[Project, import, SOC, report and review services]
    Services --> Parsers[Bounded parsers and validators]
    Parsers --> Models[Pydantic domain models]
    Models --> Repos[Session-scoped in-memory repositories and EventStore]
    Repos --> Engines[Detection, alert grouping, correlation and MITRE engines]
    Engines --> Repos
    Repos --> Reports[Deterministic report model and safe exporters]
    Repos --> Summaries[Bounded evidence summaries]
    Summaries --> Redaction[Redaction and prompt budget]
    Redaction --> AI[Optional AIClient and read-only agent tools]
    AI --> Review[Human Accept, Edit or Reject]
    Review --> Repos
    Review --> Reports
```

## Import-to-report data flow

1. A user selects a project and authorized asset, then uploads a report or log. The configured per-file limit is 20 MiB.
2. Import services validate project/asset binding and dispatch to bounded parsers. XML parsers use safe XML handling; parsed rows become validated typed records. Rejected parses cannot be committed.
3. Findings, evidence, audit rows, and events are saved to the current session's repositories. `EventStore` deduplicates normalized events and enforces the 50,000-event project cap.
4. Deterministic detection, grouping, correlation, and ATT&CK mapping operate on imported evidence and persist their results. Imported bundles are schema-validated; their hash is an integrity check, not a signature, and imported audit rows remain unverified.
5. The report model selects project-scoped records, derives counts, caps table rows, excludes pending/rejected AI outputs, and includes only accepted/edited AI sections. PDF, JSON, CSV, and Share-safe variants are rendered from that report snapshot; CSV cells are neutralized against spreadsheet formulas.

## Trust boundaries and controls

- **Uploads and bundles are untrusted.** Enforce size/schema/row limits, parse rather than execute, reject unexpected bundle fields, and keep imported audit history marked **Imported - unverified**. A recomputed bundle hash does not establish authenticity.
- **AI is optional and consent-gated.** Redact and bound evidence before provider calls. Agents can use only allowlisted read-only evidence tools; their outputs are schema- and evidence-ID-validated, then require human review before reporting.
- **Confirmation is a human decision.** A correlated state is not represented as **Confirmed** unless qualifying evidence and a current analyst approval are present. Revocation returns it to a non-confirmed state.
- **Secrets are configuration, not data.** Credentials are supplied through Streamlit secrets or environment variables and must not enter repositories, logs, reports, or AI payloads.
- **Persistence is intentionally limited.** Project state lives in Streamlit session memory. A restart loses it unless the user exports a Project Bundle; local filesystem writes are not the persistence layer.

## Streamlit Community Cloud constraints

The application caps uploads at 20 MiB and unique normalized events at 50,000 per project. These are application limits, not provider quotas. A human-supplied pre-optimization Cloud run with 50,000 benign synthetic CLF rows measured 673,888 KiB peak RSS and 652,384 KiB after cleanup. After the local memory optimization, a local run measured 408.0 MiB peak and 169.8 MiB after cleanup. The post-optimization Cloud remeasurement and current per-app memory allocation remain unknown; see [ADR-001](ADR-001-platform-limits.md). The app performs work synchronously and makes no claim of durable local storage or background processing.
