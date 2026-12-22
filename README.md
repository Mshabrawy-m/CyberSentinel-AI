# CyberSentinel AI

A Streamlit workspace for importing authorized pentest reports and security logs, reviewing deterministic detections, correlating evidence, and optionally using evidence-grounded AI agents.

## Set up locally

Requires Python 3.12.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt -r requirements-dev.txt
```

## Run

```powershell
python -m streamlit run app.py
```

The optional passcode gate is disabled unless `APP_PASSCODE` is configured. AI is optional and disabled until the user consents; Groq credentials and model names are configured through Streamlit secrets, never committed files. Do not put real assessment data or credentials in fixtures, screenshots, logs, or prompts.

## Enabling AI

In Streamlit Cloud, add `GROQ_API_KEY`, `GROQ_MODEL_MAIN`, and `GROQ_MODEL_FAST` under the app's Secrets settings. For local command-line tools, the same names can be provided as environment variables. Never save credentials in the repository or print them. Choose current model IDs from [Groq's Models page](https://console.groq.com/docs/models); model names are deliberately not hard-coded.

AI stays off until a user checks **Send redacted evidence summaries to Groq** in Settings. The app sends bounded, redacted structured summaries and permitted read-only tool results with its fixed task/schema prompt; raw uploads and raw log lines are not sent. Use only data you are authorized to process.

The connection button sends one small structured-output request to the main model. `python -m tools.groq_smoke_test` checks each configured model once and exits nonzero if either check fails; it does not retry a rate limit. Agent runs have a bounded call budget, and rate limits or timeouts can leave AI unavailable. `python -m tools.record_demo_agent_outputs --dry-run` exercises recording with FakeProvider and writes no file. A live recording requires the configured key and models; it stops at the first HTTP 429. Use `--force` only when intentionally replacing an existing `data/demo/recorded_agents.json`, then review accepted and rejected outputs before committing.

## Test

```powershell
python -m ruff check .
python -m pytest -q -m "not slow"
python -m pytest -q -m slow
```

The isolated slow CLF test median was below its 30-second budget; a slower loaded run is documented as machine variance in [ADR-001](docs/ADR-001-platform-limits.md).

Before every push, run the consolidated repository checks:

```powershell
python tools/preflight.py
```

It exits non-zero if any preflight fails and reports only PASS/FAIL checks and
per-file match counts; a private-key header without a body is informational.

## Deploy

Deploy the GitHub `main` branch to Streamlit Community Cloud and select Python 3.12. Runtime dependencies are pinned in `requirements.txt`; the upload cap is 20 MB in `.streamlit/config.toml`. Configure secrets in the Cloud app settings. The repository workflow runs Ruff and the fast test suite on pushes and pull requests.

## Data, secrets, and limitations

Session data is in memory and is not durable across Cloud restarts. Export a Project Bundle to retain work; protect bundle files as sensitive data. Bundle hashes detect accidental changes but are not signatures, so imported audit history is not proof of authenticity. Use synthetic or sanitized data only.

The SOC event store has a hard cap of 50,000 unique normalized events per project. Imports that exceed the remaining project capacity are rejected atomically. The parser's separate per-import row bound remains 100,000; the project cap is an application safety limit, not a Cloud quota. This cap is conservative because a human-supplied 50,000-row Cloud diagnostic reached 673,888 KiB peak RSS and retained 652,384 KiB after cleanup; see [ADR-001](docs/ADR-001-platform-limits.md).

The Reports page does not yet provide full project PDF/CSV/JSON exports. Cloud memory acceptance and a real ZAP export are still pending. AI is optional and its output requires human review.
