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

## Test

```powershell
python -m ruff check .
python -m pytest -q -m "not slow"
python -m pytest -q -m slow
```

The slow CLF throughput test currently exceeds its 30-second budget on the audited Windows environment; see [AUDIT_REPORT.md](docs/AUDIT_REPORT.md).

## Deploy

Deploy the GitHub `main` branch to Streamlit Community Cloud and select Python 3.12. Runtime dependencies are pinned in `requirements.txt`; the upload cap is 20 MB in `.streamlit/config.toml`. Configure secrets in the Cloud app settings. The repository workflow runs Ruff and the fast test suite on pushes and pull requests.

## Data, secrets, and limitations

Session data is in memory and is not durable across Cloud restarts. Export a Project Bundle to retain work; protect bundle files as sensitive data. Bundle hashes detect accidental changes but are not signatures, so imported audit history is not proof of authenticity. Use synthetic or sanitized data only.

The Reports page does not yet provide full project PDF/CSV/JSON exports. Cloud memory acceptance and a real ZAP export are still pending. AI is optional and its output requires human review.
