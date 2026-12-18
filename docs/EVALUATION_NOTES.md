# Detection evaluation notes — dataset v2

Run `py -3.12 -m tools.evaluate_detection`. It parses all generated event files with the
production CLF, auth.log, and mapped CSV parsers. It checks parser counts against `labels.json`
and uses the per-event `expected_rules` lists as ground truth. R012 positives are instead
events whose source IP appears in the uploaded IOC list. Metrics are event-level over 3,876
parsed records; tester activity is excluded from scoring. Benign FPR denominator is the
entire eligible benign set: **3,778 events**.

| Rule | TP | FP | FN | Precision | Recall | F1 | Benign FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| R001 | 29 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0/3,778 = 0.000 |
| R002 | 10 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0/3,778 = 0.000 |
| R003 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0/3,778 = 0.000 |
| R004 | 14 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0/3,778 = 0.000 |
| R005 | 5 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0/3,778 = 0.000 |
| R006 | 15 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0/3,778 = 0.000 |
| R007 | 30 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0/3,778 = 0.000 |
| R008 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0/3,778 = 0.000 |
| R009 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0/3,778 = 0.000 |
| R010 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0/3,778 = 0.000 |
| R011 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0/3,778 = 0.000 |
| R012 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0/3,778 = 0.000 |

The evaluator reports no rule firing on any of its twelve near-miss scenarios. These cases
include one-below-threshold bursts, a 3-pass encoded SQLi string beyond R004's two decode
passes, and in-hours admin access. Every positive scenario crosses its unchanged configured
threshold. R006 uses `firewall.csv` mapped from `src` to `src_ip`, plus `dest_ip` and
`dest_port`.

## R004 v1 miss investigation

The missed v1 record was `apache_combined.log` line 12: source `198.51.100.27`, URI
`/search?q=%27%20OR%201%3D1--`, HTTP 500. That legitimate SQLi marker matches the existing
R004 expression after two URL-decode passes; the detector pattern was not the cause. The
engine emitted at the first threshold crossing and omitted the fourth matching event from
the alert's evidence window. The engine now attaches all matching events in the qualifying
window. The v2 SQLi positive scenarios test this evidence coverage; no rule thresholds or
patterns were changed for the dataset.

Attack-dense throughput check: all 12 rules on **50,000 events** completed in **3.390 s**
with **7.8 MiB traced Python peak allocation** (13 alerts). The dataset is seeded,
synthetic, and authored by us. It is designed to exercise known rule boundaries, not to
represent real production distributions. Perfect scores on these constructed scenarios are
not a claim of real-world detection accuracy; the local benchmark does not establish Cloud
memory behavior.
# Holdout

This is a separate 147-event synthetic holdout authored from attack and benign
scenario descriptions, not from the rule regexes. Labels use `expected_rules`;
R012 positives are events whose source IP appears in the supplied IOC list.
Assessment activity is excluded from scoring. The benign false-positive
denominator is 51 events for every rule. The numbers below are measured against
the current rules, without tuning them after evaluation.

| Rule | TP | FP | FN | Precision | Recall | F1 | Benign FP / N |
|---|---:|---:|---:|---:|---:|---:|---:|
| R001 | 30 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 / 51 |
| R002 | 10 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 / 51 |
| R003 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 / 51 |
| R004 | 9 | 0 | 2 | 1.000 | 0.818 | 0.900 | 0 / 51 |
| R005 | 5 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 / 51 |
| R006 | 15 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 / 51 |
| R007 | 30 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 / 51 |
| R008 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 / 51 |
| R009 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 / 51 |
| R010 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 / 51 |
| R011 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 / 51 |
| R012 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 / 51 |

Misses:

- R004 `HOLD-0037`, `/search/union/**/select`: inline comment separators interrupt
  the contiguous `union select` phrase the current indicator expects.
- R004 `HOLD-0040`, `/search/id=7 OR 2=2`: the boolean condition is a tautology,
  but the current rule only includes the narrower `1=1` form.

False positives: none in this holdout. The blog post mentioning “union select”,
ordinary `../` referrer context, and monitoring user-agent lookalike did not alert.

Candidate rule improvements (future work, not applied): consider bounded
normalization for SQL comments between tokens and safer tautology patterns with
context constraints; validate each against a new independent sample before use.

The dataset-v2 1.00 results are sanity checks on self-authored data, not
accuracy claims. This holdout is also synthetic and small; neither result
establishes real-world accuracy.

## Correlation evaluation

Scores are heuristics, not probabilities. These scenarios are self-authored
fixtures that check the state transitions and evidence gates. They do not
measure real-world accuracy. The attack-only case has no finding to correlate.

| Scenario | Expected | Actual |
|---|---|---|
| Vulnerability and attack | corroborated | corroborated |
| Vulnerability only | no_related_evidence | no_related_evidence |
| Attack only | no finding | no finding |
| Scanner noise only | no_related_evidence | no_related_evidence |
| Wrong asset | no_related_evidence | no_related_evidence |
| Wrong time | no_related_evidence | no_related_evidence |
| Password spraying and unrelated finding | no_related_evidence | no_related_evidence |
| Partial IP overlap | potentially_related | potentially_related |
| Multiple sources | corroborated | corroborated |
| Single generic 500 | no_related_evidence | no_related_evidence |
| Injection text in logs | no_related_evidence | no_related_evidence |
| Empty logs | no_related_evidence | no_related_evidence |
| Exposure without matching activity | no_related_evidence | no_related_evidence |

The engine never assigns confirmed automatically. The boundary tests also
check the score thresholds and the requirement for a direct indicator and
audited analyst approval.
