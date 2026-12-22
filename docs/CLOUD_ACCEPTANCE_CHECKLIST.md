# Deployed Cloud acceptance checklist

Use this checklist in a browser against
<https://threadwatch.streamlit.app/>. These are human checks: AppTest and CI do
not verify Cloud behavior. Use a fresh private browser window for the lock and
demo-data walkthrough. Never record the passcode, API key, or any secret in
screenshots, notes, or the evidence table. Do not create a gate tag until the
human explicitly accepts that gate.

## Shared walkthrough

- [ ] Open the deployed app. If the passcode gate is configured, verify
  **Passcode required**, enter the passcode in **App passcode**, and click
  **Unlock**. Confirm that the protected app appears only after unlock.
- [ ] Confirm **Overview** is the initial page and the sidebar is visible.
  Expand **Assess**, **Detect**, **Analyze**, and **Output**. Verify that every
  entry opens and renders without an exception:
  - Assess: Overview, Projects, Assets, Pentest, Vulnerabilities
  - Detect: SOC Logs, Detections, Alerts, Incidents
  - Analyze: MITRE, Red-to-Blue, AI Agents
  - Output: Reports, Settings, Audit Log
- [ ] Open **Assess > Projects** and click **Load demo dataset**. Confirm the
  page identifies the data as synthetic.
- [ ] Open **Assess > Vulnerabilities**. Find the synthetic SQL injection
  finding from the demo ZAP report. Treat the finding as scanner evidence, not
  proof of successful exploitation.
- [ ] Open **Detect > Detections** and click **Run detection**. Confirm the run
  completes; note any alert count shown, including zero.
- [ ] Open **Detect > Alerts**. Inspect the alert groups and evidence
  references. Open **Detect > Incidents**, choose an **Alert group**, enter a
  review title, and click **Create incident**. Confirm the new incident and
  its timeline are visible.
- [ ] Open **Analyze > Red-to-Blue**. Select the demo project and inspect the
  displayed state, evidence, and score explanation. Try **Run correlation** if
  it has not been run. A result is not required to be Confirmed. Confirm is
  available only for an eligible result with the required direct indicator and
  score; if eligible, enter an analyst and reason, click **Approve
  confirmation**, then **Revoke approval**, and verify the resulting state
  after each action. If no result qualifies, record that fact; do not bypass
  the approval gate or manufacture evidence.
- [ ] Open **Analyze > MITRE**. Check the coverage disclaimer, search for a
  technique, open its detail, and confirm the page describes imported rules and
  sources rather than claiming complete environment coverage.
- [ ] Open **Analyze > AI Agents** with consent off. Confirm the page says AI
  is off and the **Run** button is disabled. Choose **Demo Mode** and verify
  any recorded sample is labeled as a recorded sample, not live AI.
- [ ] If the human has configured a Groq key and model names, open
  **Output > Settings**, check **Send redacted evidence summaries to Groq**,
  and click **Test AI connection**. Confirm a PASS/FAIL result and latency/
  token information without exposing the key. Then open **Analyze > AI
  Agents**, keep consent on, run one available agent, and verify its output
  awaits human review. Review and accept/edit it before expecting it in a
  report. If Groq is unavailable or not configured, leave this step pending;
  never paste credentials into this checklist.
- [ ] Open **Output > Reports**. Select the demo project, keep the desired
  sections selected, choose **Full**, and click **Generate report**. Confirm
  the summary and download buttons for PDF, JSON, and each CSV table. Repeat
  with **Share-safe**. Download and inspect both modes; do not assume Share-safe
  contains a reversible mapping.
- [ ] Open **Assess > Projects**. Select the demo project under **Project to
  export**, check **Include imported events**, then click **Export project
  bundle** and retain the downloaded bundle securely. Reboot the deployed app
  by opening the app menu, clicking **Manage app**, then **Reboot app** in the
  Streamlit Community Cloud workspace. Reopen the app, then use **Assess >
  Projects > Import project bundle** to upload the saved bundle and click
  **Import bundle**. Confirm the project and its records return. This tests
  bundle recovery across a restart; it does not make server session storage
  durable.
- [ ] On **Assess > Pentest**, select a project and asset, then attempt to
  upload a non-sensitive test file larger than 20 MB. Confirm the uploader
  rejects it before parsing and record the exact message shown by the deployed
  browser. Do not use assessment data for this size test.

## Gate B — parsers and deployed memory

- [ ] Validate an authorized, sanitized real Nmap report and a real ZAP report
  through **Assess > Pentest**. Record parser outcomes and any unsupported
  fields; do not scan a third-party host to produce samples.
- [ ] Open **Output > Settings > Diagnostics**. Click **Run load test**, wait
  for completion, and record peak RSS, after-cleanup RSS, parse seconds, and
  detection seconds. Click **Run load test** a second time and record the
  same measurements. Confirm the results report 50,000 parsed synthetic rows
  and state the alert count.

| Run | Date/time (UTC) | Parsed rows | Peak RSS (MiB) | After-cleanup RSS (MiB) | Parse (s) | Detection (s) | Notes |
|---|---|---:|---:|---:|---:|---:|---|
| 1 |  |  |  |  |  |  |  |
| 2 |  |  |  |  |  |  |  |

Use the larger measured peak for the cap decision:

- Peak **≤600 MiB**: keep the 50,000-event project cap.
- Peak **>600 and ≤800 MiB**: keep the 50,000-event cap and record the
  remaining memory margin as a limitation.
- Peak **>800 MiB**: lower the project cap to 25,000 before accepting Cloud
  memory. This threshold is an internal decision rule, not a published Cloud
  allocation.

Gate B stays unchecked until real Nmap/ZAP parser evidence and post-optimization
Cloud measurements have been reviewed by the human.

## Gate C — deterministic workflow without AI

- [ ] In **Output > Settings**, leave **Send redacted evidence summaries to
  Groq** unchecked. In **Analyze > AI Agents**, confirm **Run** is disabled.
- [ ] With the demo loaded, run **Detect > Detections**, inspect **Detect >
  Alerts**, then open **Analyze > MITRE** and **Analyze > Red-to-Blue**.
  Confirm deterministic detection, grouping, mapping, and correlation pages
  work without an AI key or consent.

Gate C stays unchecked until the human confirms the no-LLM workflow.

## Gate D — correlation state and analyst approval

- [ ] In **Analyze > Red-to-Blue**, inspect each displayed state and its
  evidence references. Confirm an automatic run does not produce Confirmed.
- [ ] If a result is eligible, record a reason with **Approve confirmation**,
  then use **Revoke approval** and confirm the state changes back. If no
  result is eligible, verify no approval control is offered and record that
  outcome.
- [ ] Open **Output > Audit Log** and verify the approval/revocation actions
  are represented as analyst actions.

Gate D stays unchecked until the human confirms the state wording and
approval/revocation behavior.

## Gate E — optional AI

- [ ] In **Output > Settings**, confirm the AI connection button is disabled
  when the key/model configuration is absent or consent is off.
- [ ] If using live Groq, configure credentials only in Streamlit Cloud
  Secrets, enable the explicit consent checkbox, and run **Test AI
  connection** once. Never show, copy, or record the secret.
- [ ] In **Analyze > AI Agents**, run one agent against an available target.
  Check that only redacted summaries are sent and that output remains pending
  until the analyst accepts, edits, or rejects it. Confirm only accepted or
  edited output is eligible for **Output > Reports**.
- [ ] If no key is available or the provider is down, verify the deterministic
  workflow still works and use **Demo Mode** only for clearly labeled recorded
  samples. Do not describe a recorded sample as a live model result.

Gate E stays unchecked until the human has reviewed the live workflow or
explicitly documented why it remains pending.

## Gate 7 — final Cloud acceptance

- [ ] Complete the shared walkthrough, review the two Cloud diagnostics, and
  inspect any errors, timeouts, browser upload-limit messages, or session-reset
  behavior.
- [ ] Reconfirm **Overview** navigation after unlock, data recovery through the
  exported/imported bundle, report modes, AI consent/review gating, and the
  documented 50,000/25,000 cap decision.
- [ ] Record the deployed URL, date, browser, outcomes, and unresolved items
  in the project evidence. Gate 7 remains human-only.
