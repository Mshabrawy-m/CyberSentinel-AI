# Seven-minute defense demonstration

## Story

Follow one synthetic SQL injection indicator from a ZAP import to matching
synthetic Apache request evidence, deterministic alerts, and a Red-to-Blue
review. The point is traceable evidence and analyst-controlled conclusions,
not a claim that the sample proves exploitation.

## Timed click path

### 0:00–0:35 — Set expectations

**Click:** Open **Assess > Overview** (or open the app; Overview is the default).

**Say:** “CyberSentinel is a bounded assessment and evidence workbench. It
starts with imported evidence and deterministic rules; AI is optional. This
workspace uses clearly labeled, self-authored synthetic data.”

### 0:35–1:05 — Load the demo

**Click:** **Assess > Projects > Load demo dataset**. Wait for the success
message.

**Say:** “This loads the demo ZAP finding and Apache/authentication log
scenarios into the session. The records are synthetic, so they demonstrate the
workflow rather than describe a real target.”

### 1:05–1:40 — Inspect the scanner evidence

**Click:** **Assess > Vulnerabilities**. Find **Synthetic SQL injection
indicator** and open its detail/evidence.

**Say:** “The ZAP sample reports a CWE-89 SQL injection indicator and carries
the URI and source evidence. A scanner finding is an observation to review;
it is not proof that data was accessed or that exploitation succeeded.”

### 1:40–2:10 — Locate the log source

**Click:** **Detect > SOC Logs**. Point to **Total events** and
**Assessment activity**, and verify the project and **Bind log source to
asset** selection, then return to the navigation.

**Say:** “The related request pattern is present in the synthetic Apache
scenario. Imports are bounded, normalized, and attached to a project asset;
the application does not execute log contents.”

### 2:10–2:55 — Run deterministic detection

**Click:** **Detect > Detections > Run detection**. Read the actual alert count
shown by this session; do not memorize or promise a count.

**Say:** “These alerts come from the configured deterministic rules and link
back to event IDs. Assessment activity from configured tester IPs is excluded
from attack scoring. A matching request pattern raises an alert for review;
it does not establish a successful exploit.”

### 2:55–3:35 — Group and create an incident

**Click:** **Detect > Alerts** and point to a group and its evidence
references. Open **Detect > Incidents**, choose an **Alert group**, enter a
short review title, and click **Create incident**.

**Say:** “Related alerts can be grouped by source and asset, then assembled
into an incident timeline. The analyst records the incident and triage
decisions; the system does not silently convert an alert into a confirmed
incident.”

### 3:35–4:35 — Review Red-to-Blue correlation

**Click:** **Analyze > Red-to-Blue**, select the demo project, choose the
SQLi-related finding, and click **Run correlation** if a result is not already
shown. Review the state, score explanation, known/unknown/not-proven entries,
and evidence references.

**Say:** “Correlation checks asset-bound evidence in its time window. Scores
are heuristics, not probabilities. A state such as Corroborated is not
Confirmed. Confirmation requires an eligible direct indicator and threshold,
plus an analyst reason and approval; approval can be revoked. If this demo
finding is not eligible, I leave it unconfirmed rather than manufacturing
evidence.”

If the UI offers **Approve confirmation**, demonstrate the analyst reason,
approval, and **Revoke approval** only when the on-screen result satisfies the
eligibility gate. Otherwise, describe the control without trying to bypass it.

### 4:35–5:05 — Show ATT&CK context

**Click:** **Analyze > MITRE**. Search for SQL injection or a related technique,
then open a technique detail.

**Say:** “This maps imported rules and sources to the bundled ATT&CK subset.
Coverage reflects imported rules and sources only; it is not a claim that the
environment is fully covered.”

### 5:05–6:10 — Generate report artifacts

**Click:** **Output > Reports**. Select the demo project, keep the desired
sections, choose **Full**, click **Generate report**, and point out **Download
PDF**, **Download JSON**, and the CSV table downloads. Switch to **Share-safe**
and generate again.

**Say:** “The same report model produces PDF, JSON, and table-level CSV.
Share-safe pseudonymizes identifiers instead of including a reversible mapping.
Pending or rejected AI outputs are excluded; only human-reviewed AI sections
can appear.”

Do not spend the defense waiting for every file download; show the controls
and use the backup artifact/video if the browser is slow.

### 6:10–6:40 — Close the AI loop without a live call

**Click:** **Analyze > AI Agents**. With consent off, point out **Run** is
disabled. Select **Demo Mode** and show a recorded sample only if one is
available and clearly labeled.

**Say:** “Live AI requires configuration and explicit consent. Its payload is
redacted evidence summaries, and output remains subject to evidence checks
and analyst review. A recorded sample is not a live model result.”

### 6:40–7:00 — State the limits

**Click:** Return to **Assess > Overview**.

**Say:** “The evaluation uses synthetic, self-authored data and small sanity
checks, not real traffic. Correlation scores are heuristics; Confirmed needs
analyst approval; tester IPs are excluded; AI is optional. The next acceptance
step is human validation of deployed Cloud memory and real parser samples.”

## Likely committee questions

- **How large are the evaluation sets?** “The synthetic v2 set has 3,876
  labeled events; the independently authored holdout has 147. They are
  sanity checks, not production validation.”
- **What did the holdout show?** “There were no false positives among 51
  benign events. R004 had 9 true positives and 2 misses, with recall 0.818
  and F1 0.900. The two misses and their reasons are listed in
  `docs/EVALUATION.md`.”
- **Does correlation prove exploitation?** “No. Its 13-scenario test matrix
  checks expected behavior. Confirmed is never automatic; it requires the
  direct-indicator gate and analyst approval.”
- **How fast is it?** “The evaluation recorded a local 50,000-line CLF median
  of 19.867 seconds and a demo PDF render of 0.166 seconds (174,443 bytes).
  Those are local measurements for the evaluation revision, not Cloud
  service-level claims.”
- **How was AI quality measured?** “A representative schema-valid rate and
  live Groq metrics are pending. The FakeProvider safeguard suites reported
  20 passing tests; they validate code paths, not model quality.”
- **Does the MITRE count mean full coverage?** “No. The evaluation describes
  the imported rules and sources only; the UI states that limitation.”

## Fallback plan

- **Cloud unavailable:** run locally with `python -m streamlit run app.py`,
  open **Projects > Load demo dataset**, and follow the same click path. Keep
  the demonstration synthetic and do not substitute a real target.
- **Groq unavailable or unconfigured:** leave consent off, show **AI Agents >
  Demo Mode** only if a labeled recorded sample is present, and state that no
  live request occurred. Do not enter a key during the defense.
- **Slow page, download, or network:** skip waiting, explain the expected
  evidence trail, and show the approved backup video. Do not present a
  screenshot or recorded AI sample as current live output.
