# CyberSentinel AI

CyberSentinel AI is a Streamlit workspace for importing authorized pentest reports and security logs, reviewing deterministic detections, correlating evidence, and preparing traceable reports. Optional AI analysis is grounded in redacted evidence and requires explicit consent and human review.

## What it is—and is not

- It is an evidence-review and demonstration tool, not a SIEM or a replacement for incident-response tooling.
- It imports assessment reports; it does not scan targets, exploit vulnerabilities, block traffic, or guarantee detection.
- Detection and correlation scores are heuristics, not probabilities. A **Confirmed** result requires direct evidence and analyst approval.
- Included demo data is synthetic and self-authored. Evaluation on it is a sanity check, not proof of real-world effectiveness.
- Live Groq analysis is optional. The application remains usable with AI off.

## Quick start

Requires Python 3.12.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt -r requirements-dev.txt
python -m streamlit run app.py
```

In the app, use **Projects → Load demo dataset** for a clearly labeled synthetic walkthrough. To test imports, use only data you are authorized to process.

## Secrets

Never commit credentials or put them in fixtures, screenshots, logs, prompts, or bundles. Configure the optional `APP_PASSCODE` through Streamlit secrets. For local Streamlit secrets, keep `.streamlit/secrets.toml` private and untracked; `.env` files are also private and ignored.

## Enabling AI

Configure `GROQ_API_KEY`, `GROQ_MODEL_MAIN`, and `GROQ_MODEL_FAST` through Streamlit secrets or environment variables. The example templates use `openai/gpt-oss-120b` for main and `openai/gpt-oss-20b` for fast; confirm account availability on [Groq's Models page](https://console.groq.com/docs/models). Never commit or share the API key. AI remains off until the user consents. Only bounded, redacted summaries and permitted read-only tool results may be sent; raw uploads and raw log lines are not sent. Review every generated result before including it in a report. Rate limits and model availability vary by account; see [ADR-001](docs/ADR-001-platform-limits.md).

## Tests and preflight

```powershell
python -m ruff check .
python -m pytest -q -m "not slow"
python -m pytest -q
python tools/preflight.py
```

Run the preflight on a clean, synchronized `main` before each push. It checks lint/tests, dependency health and pins, tracked-file secret patterns, Streamlit navigation configuration, ignored secret-file status, gate tags, and branch/worktree status. Its report contains check results and secret match counts only.

## Deploy

Deploy the GitHub `main` branch to Streamlit Community Cloud, select Python 3.12, and configure secrets in the app's Secrets settings. Runtime dependencies are pinned in `requirements.txt`; the upload limit is 20 MiB in `.streamlit/config.toml`. The GitHub Actions workflow runs Ruff and the fast test suite.

## Limits and known gaps

- Session data is held in memory and is lost when the app restarts. Export a Project Bundle to preserve work; protect it as sensitive data. Its SHA-256 detects accidental changes but is not an authenticity signature, and imported audit history is labeled unverified.
- The project cap is 50,000 unique normalized events; a single import is separately bounded at 100,000 rows. File upload is capped at 20 MiB. These application limits do not establish the Cloud account's memory allocation.
- A human-supplied pre-optimization Cloud diagnostic for 50,000 benign synthetic CLF rows measured 673,888 KiB peak RSS and 652,384 KiB after cleanup. After local optimization, the corresponding local run measured 408.0 MiB peak and 169.8 MiB after cleanup; a post-optimization Cloud remeasurement is pending. See [ADR-001](docs/ADR-001-platform-limits.md) and [the acceptance checklist](docs/CLOUD_ACCEPTANCE_CHECKLIST.md).
- Real ZAP export validation, live Groq evaluation, deployed Cloud memory acceptance, and the final visual review remain pending. Current evaluation results and their scope are in [EVALUATION.md](docs/EVALUATION.md).

## Screenshots

Screenshots are generated locally by `tools/capture_screenshots.py` (DEV-ONLY Playwright; not a runtime dependency). Install Chromium and run the script from the project root:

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

## Bundled data and attribution

The demo fixtures are generated synthetic data. The bundled Enterprise ATT&CK subset is derived from the official [MITRE ATT&CK STIX data](https://github.com/mitre-attack/attack-stix-data) and is subject to [MITRE's terms of use](https://attack.mitre.org/resources/terms-of-use/); retain its attribution and applicable license notices when redistributing it. No Loghub sample data is bundled. If Loghub data is added later, preserve the [Loghub license notice and citation requirements](https://github.com/logpai/loghub/blob/master/LICENSE); its terms are for research/academic use and are not an Apache-2.0 grant.

## Architecture and status

See [ARCHITECTURE.md](docs/ARCHITECTURE.md) for the layer and trust-boundary diagrams. Current completion, human gates, and next actions are tracked in [STATUS.md](docs/STATUS.md); gate status is human-verified only.
