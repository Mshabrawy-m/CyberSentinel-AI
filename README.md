# CyberSentinel AI

CyberSentinel AI is a Streamlit workspace for importing authorized pentest reports and security logs, reviewing deterministic detections, correlating evidence, and preparing traceable reports. Optional AI analysis is grounded in redacted evidence and requires explicit consent and human review.

## Features

- **Projects/assets**: manage authorized scope, asset binding, and tester-IP context.
- **Pentest import**: preview/confirm Nmap XML and ZAP JSON/XML (plus generic mapped formats) with bounded parsing and import history.
- **Vulnerabilities**: review normalized vulnerabilities, exposures, and informational observations separately; track lifecycle and audit notes.
- **SOC logs**: map/import bounded CLF/CSV/JSON/NDJSON/auth.log data with UTC normalization, invalid-row reporting, and project event caps.
- **Detections/alerts/incidents**: run deterministic YAML rules, group evidence-linked alerts, and record analyst incident timelines.
- **MITRE/Red-to-Blue**: map imported evidence to a bundled ATT&CK subset and review heuristic correlation states; confirmation requires analyst approval and a reason.
- **Reports**: generate Full or Share-safe PDF/JSON/CSV outputs from the same report model; pending/rejected AI output is excluded.
- **AI (optional)**: consent-gated Groq analysis with redaction, evidence-ID checks, and human review. Demo Mode shows recorded samples only when present.
- **Bundles/audit**: export/import project bundles and review a read-only audit log.

## What it is not

- Not a SIEM, EDR, SOAR platform, or replacement for incident-response tooling.
- Not a scanner or exploitation tool: it imports assessment reports and logs; it does not scan targets, exploit vulnerabilities, or block traffic.
- Not proof of compromise: detection/correlation scores are heuristics, not probabilities. **Confirmed** requires direct evidence and analyst approval.
- Not a real-world validation: included demo data is synthetic and self-authored; evaluation on it is a sanity check.
- Not autonomous AI: live Groq is optional and unverified in this workspace until human Gate E is completed.

## Quick start

Requires Python 3.12.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt -r requirements-dev.txt
python -m streamlit run app.py
```

In the app, use **Projects → Load demo dataset** for a clearly labeled synthetic walkthrough. To test imports, use only data you are authorized to process.

## Screenshots

Generated locally by `tools/capture_screenshots.py` (DEV-ONLY Playwright; not a runtime dependency). See [docs/screenshots/](docs/screenshots/) for the full set.

```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
python -m playwright install chromium
python tools\capture_screenshots.py
```

The script starts a temporary local Streamlit server with the passcode gate disabled, loads the demo dataset, and writes full-page PNGs for every registered page to `docs/screenshots/` at 1440x900 (`<page>-desktop.png`) and 390x844 (`<page>-mobile.png`). Run it only on synthetic or sanitized data and review the output before publication.

![Overview](docs/screenshots/overview-desktop.png)

![Red-to-Blue](docs/screenshots/red-to-blue-desktop.png)

![Vulnerabilities](docs/screenshots/vulnerabilities-desktop.png)

## Known limitations

- **Synthetic evaluation**: detection/correlation results are sanity checks on self-authored fixtures, not real-world performance.
- **Heuristic scores**: correlation scores are heuristics, not probabilities; no automatic "Confirmed" state.
- **ZAP validation scope**: parsers were validated on real ZAP 2.17.1 output from a local synthetic target, not on an internet application.
- **Cloud memory limit unknown**: measured Cloud load-test peaks were 565,556 KiB and 788,280 KiB RSS (ADR-001 observations); the provider limit is unknown.
- **Event cap**: 50,000 unique normalized events per project; a single import is separately bounded at 100,000 rows; upload cap is 20 MiB.
- **AI optional and unverified live**: FakeProvider tests pass, but live Groq metrics/quality remain pending human Gate E verification.
- **Session/bundle limits**: session data is in-memory and lost on restart. Export a Project Bundle to preserve work. The bundle SHA-256 detects accidental changes but is not an authenticity signature; imported audit history is labeled unverified.

Details: [docs/LIMITATIONS.md](docs/LIMITATIONS.md), [docs/EVALUATION.md](docs/EVALUATION.md), [docs/ADR-001-platform-limits.md](docs/ADR-001-platform-limits.md).

## Secrets

Never commit credentials or put them in fixtures, screenshots, logs, prompts, or bundles. Configure the optional `APP_PASSCODE` through Streamlit secrets. For local Streamlit secrets, keep `.streamlit/secrets.toml` private and untracked; `.env` files are also private and ignored.

## Enabling AI

Configure `GROQ_API_KEY`, `GROQ_MODEL_MAIN`, and `GROQ_MODEL_FAST` through Streamlit secrets or environment variables. The example templates use `openai/gpt-oss-120b` for main and `openai/gpt-oss-20b` for fast; confirm account availability on [Groq's Models page](https://console.groq.com/docs/models). Never commit or share the API key. AI remains off until the user consents. Only bounded, redacted summaries and permitted read-only tool results may be sent; raw uploads and raw log lines are not sent. Review every generated result before including it in a report.

## Tests and preflight

```powershell
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m pytest -q -m "not slow"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe tools\preflight.py
```

Run the preflight on a clean, synchronized `main` before each push. It checks lint/tests, dependency health and pins, tracked-file secret patterns, Streamlit navigation configuration, ignored secret-file status, gate tags, and branch/worktree status. Its report contains check results and secret match counts only.

## Deploy

Deploy the GitHub `main` branch to Streamlit Community Cloud, select Python 3.12, and configure secrets in the app's Secrets settings. Runtime dependencies are pinned in `requirements.txt`; the upload limit is 20 MiB in `.streamlit/config.toml`. The GitHub Actions workflow runs Ruff and the fast test suite.

## Bundled data and attribution

The demo fixtures are generated synthetic data. The bundled Enterprise ATT&CK subset is derived from the official [MITRE ATT&CK STIX data](https://github.com/mitre-attack/attack-stix-data) and is subject to [MITRE's terms of use](https://attack.mitre.org/resources/terms-of-use/); retain its attribution and applicable license notices when redistributing it. No Loghub sample data is bundled. If Loghub data is added later, preserve the [Loghub license notice and citation requirements](https://github.com/logpai/loghub/blob/master/LICENSE).

## Architecture and status

See [ARCHITECTURE.md](docs/ARCHITECTURE.md) for the layer and trust-boundary diagrams. Current completion, human gates, and next actions are tracked in [STATUS.md](docs/STATUS.md); gate status is human-verified only.
