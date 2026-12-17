# Detection evaluation notes

Run with `py -3.12 -m tools.evaluate_detection`. The evaluator parses the checked-in
Apache Combined Log and auth.log through the production parsers, aligns parsed events with
`labels.json`, suppresses the four `assessment_activity` records, and runs every bundled
rule. Rule-specific source/label classes are listed in `tools/evaluate_detection.py`.
Precision, recall, and F1 are event-level; benign FPR is benign events included in that
rule's source domain. `—` means the labeled set has no positive examples or the rule was
not applicable, so that metric is undefined.

Measured on 32 labeled events (28 eligible after assessment-activity suppression), 9
benign records overall:

| Rule | State / labeled positives | TP / FP / FN | Precision | Recall | F1 | Benign FPR |
|---|---:|---:|---:|---:|---:|---:|
| R001 | measured / 5 | 5 / 0 / 0 | 1.000 | 1.000 | 1.000 | 0/1 = 0.000 |
| R002 | measured / 5 | 0 / 0 / 5 | — | 0.000 | 0.000 | 0/1 = 0.000 |
| R003 | measured / 5 | 0 / 0 / 5 | — | 0.000 | 0.000 | 0/1 = 0.000 |
| R004 | measured / 4 | 3 / 0 / 1 | 1.000 | 0.750 | 0.857 | 0/8 = 0.000 |
| R005 | measured / 4 | 0 / 0 / 4 | — | 0.000 | 0.000 | 0/8 = 0.000 |
| R006 | not applicable: no destination-port field data | — | — | — | — | — |
| R007 | measured / 4 | 0 / 0 / 4 | — | 0.000 | 0.000 | 0/8 = 0.000 |
| R008 | no labeled positive examples | — | — | — | — | 0/8 = 0.000 |
| R009 | no labeled positive examples | — | — | — | — | 0/8 = 0.000 |
| R010 | no labeled positive examples | — | — | — | — | 0/8 = 0.000 |
| R011 | no labeled positive examples | — | — | — | — | 0/8 = 0.000 |
| R012 | measured / 19 IOC-related malicious events | 2 / 0 / 17 | 1.000 | 0.105 | 0.190 | 0/9 = 0.000 |

R002/R003 have five labeled auth failures, below their configured requirements (ten
distinct users for R002; five failures followed by a success for R003). R005 has four
SQLi-labeled events, below its five-error threshold. R007 has four 404 enumeration events,
below its 30-event threshold. These are measured misses, not threshold adjustments. Rules
without corresponding positive labels cannot be evaluated for recall; R006 lacks the
required destination-port data.

Throughput check: all 12 rules on 50,000 normalized events completed in **1.117 s** with
**3.0 MiB** traced Python peak allocation (one run; synthetic benign input; R006 correctly
reported not applicable). This is a local timing result, not a Cloud memory measurement.

Limitations: these are small synthetic fixtures authored by us, with deliberately sparse
attack examples and no positive examples for several rules. The results are not a claim of
real-world detection accuracy, and the local benchmark does not establish Streamlit Cloud
resource behavior.
