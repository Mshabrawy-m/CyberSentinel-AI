# Seven-minute defense demonstration

## Before you start

- Sign in with the app passcode if the gate is shown (the passcode is configured outside the repository; never store or display it).
- Project data lives only in the current browser session. **Never refresh the browser or open a page by URL during the demo** — that starts a new session and loses the loaded data. Navigate only with the sidebar links.
- Right after loading the demo, click **Assess > Projects > Export project bundle** and save the file. Know how to restore it with **Import project bundle** followed by **Import bundle** on the same page if the session is lost.
- If memory looks high on Streamlit Community Cloud, use the app menu > **Manage app** > **Reboot app**, then reopen the app and re-import the saved bundle.
- Load the demo only once per session. Use synthetic or sanitized data only.

## Story

Follow one synthetic SQL injection indicator from a ZAP import to matching synthetic Apache request evidence, deterministic alerts, and a Red-to-Blue review. The point is traceable evidence and analyst-controlled conclusions, not a claim that the sample proves exploitation.

## Timed click path (target: 7:00)

### 0:00–0:30 (30 s) — Set expectations

**Click:** Open **Assess > Overview** (default page).

**Say:** “CyberSentinel is a bounded assessment and evidence workbench. It starts with imported evidence and deterministic rules; AI is optional. This workspace uses clearly labeled, self-authored synthetic data.”

### 0:30–1:00 (30 s) — Load the demo

**Click:** **Assess > Projects > Load demo dataset**. Wait for the success message.

**Say:** “This loads the demo ZAP finding and Apache/authentication log scenarios into the session. The records are synthetic, so they demonstrate the workflow rather than describe a real target.”

### 1:00–1:40 (40 s) — Inspect the scanner evidence

**Click:** **Assess > Vulnerabilities**. Find **Synthetic SQL injection indicator** and open its detail/evidence. If needed, use the **Kind** filter (`Vulnerabilities`, `Exposures`, or `Observations`) to show how informational ZAP observations are listed separately.

**Say:** “The ZAP sample reports a CWE-89 SQL injection indicator and carries the URI and source evidence. A scanner finding is an observation to review; it is not proof that data was accessed or that exploitation succeeded.”

### 1:40–2:10 (30 s) — Locate the log source

**Click:** **Detect > SOC Logs**. Point to **Total events** and **Assessment activity**, and verify the project and **Bind log source to asset** selection.

**Say:** “The related request pattern is present in the synthetic Apache scenario. Imports are bounded, normalized, and attached to a project asset; the application does not execute log contents.”

### 2:10–2:50 (40 s) — Run deterministic detection

**Click:** **Detect > Detections > Run detection**. Read the actual alert count shown by this session; do not memorize or promise a count.

**Say:** “These alerts come from the configured deterministic rules and link back to event IDs. Assessment activity from configured tester IPs is excluded from attack scoring. A matching request pattern raises an alert for review; it does not establish a successful exploit.”

### 2:50–3:30 (40 s) — Group and create an incident

**Click:** **Detect > Alerts** and point to a group and its evidence references. Open **Detect > Incidents**, choose an **Alert group**, enter a short review title, and click **Create incident**.

**Say:** “Related alerts can be grouped by source and asset, then assembled into an incident timeline. The analyst records the incident and triage decisions; the system does not silently convert an alert into a confirmed incident.”

### 3:30–4:30 (60 s) — Review Red-to-Blue correlation

**Click:** **Analyze > Red-to-Blue**, select the demo project, choose the SQLi-related finding, and click **Run correlation** if a result is not already shown. Review the state, score explanation, known/unknown/not-proven entries, and evidence references.

**Say:** “Correlation checks asset-bound evidence in its time window. Scores are heuristics, not probabilities. A state such as Corroborated is not Confirmed. Confirmation requires an eligible direct indicator and threshold, plus an analyst **Decision reason \*** and **Approve confirmation**; approval can be revoked with **Revoke approval**. If this demo finding is not eligible, I leave it unconfirmed rather than manufacturing evidence.”

If the UI offers **Approve confirmation**, demonstrate the analyst reason, approval, and **Revoke approval** only when the on-screen result satisfies the eligibility gate. Otherwise, describe the control without trying to bypass it.

### 4:30–5:00 (30 s) — Show ATT&CK context

**Click:** **Analyze > MITRE**. Search for SQL injection or a related technique, then open a technique detail.

**Say:** “This maps imported rules and sources to the bundled ATT&CK subset. Coverage reflects imported rules and sources only; it is not a claim that the environment is fully covered.”

### 5:00–6:00 (60 s) — Generate report artifacts

**Click:** **Output > Reports**. Select the demo project, keep the desired sections, choose **Export mode: Full**, click **Generate report**, and point out **Download PDF**, **Download JSON**, and the CSV table downloads. Switch to **Share-safe** and generate again.

**Say:** “The same report model produces PDF, JSON, and table-level CSV. Share-safe pseudonymizes identifiers instead of including a reversible mapping. Pending or rejected AI outputs are excluded; only human-reviewed AI sections can appear.”

Do not spend the defense waiting for every file download; show the controls and use the backup artifact/video if the browser is slow.

### 6:00–6:30 (30 s) — Close the AI loop without a live call

**Click:** **Analyze > AI Agents**. With consent off, point out **Run** is disabled. Select **Demo Mode** and show a recorded sample only if one is available and clearly labeled.

**Say:** “Live AI requires configuration and explicit consent. Its payload is redacted evidence summaries, and output remains subject to evidence checks and analyst review. A recorded sample is not a live model result.”

### 6:30–7:00 (30 s) — State the limits

**Click:** Return to **Assess > Overview**.

**Say:** “The evaluation uses synthetic, self-authored data and small sanity checks, not real traffic. Correlation scores are heuristics; Confirmed needs analyst approval; tester IPs are excluded; AI is optional. The next acceptance step is human validation of deployed Cloud memory and real parser samples.”

## Likely committee questions

- **How large are the evaluation sets?** “The synthetic v2 set has 3,876 labeled events; the independently authored holdout has 147. They are sanity checks, not production validation.”
- **What did the holdout show?** “There were no false positives among 51 benign events. R004 had 9 true positives and 2 misses, with recall 0.818 and F1 0.900. The two misses and their reasons are listed in `docs/EVALUATION.md`.”
- **Does correlation prove exploitation?** “No. Its 13-scenario test matrix checks expected behavior. Confirmed is never automatic; it requires the direct-indicator gate and analyst approval.”
- **How fast is it?** “The evaluation recorded a local 50,000-line CLF median of 19.867 seconds and a demo PDF render of 0.166 seconds (174,443 bytes). Post-optimization Cloud load tests on 50,000 synthetic CLF rows peaked at 565,556 KiB and 788,280 KiB RSS (ADR-001 observations). Those are local/observed measurements, not Cloud service-level claims.”
- **How was AI quality measured?** “A representative schema-valid rate and live Groq metrics are pending. The FakeProvider safeguard suites reported 20 passing tests; they validate code paths, not model quality.”
- **Does the MITRE count mean full coverage?** “No. The evaluation describes the imported rules and sources only; the UI states that limitation.”

## Fallback plan

- **Cloud unavailable:** run locally with `python -m streamlit run app.py`, open **Projects > Load demo dataset**, and follow the same click path. Keep the demonstration synthetic and do not substitute a real target.
- **Groq unavailable or unconfigured:** leave consent off, show **AI Agents > Demo Mode** only if a labeled recorded sample is present, and state that no live request occurred. Do not enter a key during the defense.
- **Slow page, download, or network:** skip waiting, explain the expected evidence trail, and show the approved backup video. Do not present a screenshot or recorded AI sample as current live output.
