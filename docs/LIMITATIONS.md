# Limitations

This page states the main limits of CyberSentinel AI as implemented. It is intended to be cited as an honest scope statement.

## Data

- **Synthetic demo data.** Bundled demo fixtures are self-authored and labeled synthetic. They demonstrate workflow, not real incidents.
- **No real-world dataset claim.** The detection evaluation uses a 3,876-event synthetic v2 set and a 147-event independent holdout (self-authored). Zero false positives on these fixtures does not establish a production false-positive rate.
- **Imported data is untrusted.** Uploads/logs are treated as data: parsing is bounded, XML uses `defusedxml`, and rows/fields are validated. Unsupported or malformed input is skipped/reported, not executed.

## Evaluation

- **Deterministic detection/correlation only.** Rule metrics and the 13-scenario correlation matrix are sanity checks on authored fixtures (`docs/EVALUATION.md`). They do not prove real-world detection or exploitation.
- **ZAP parser validation scope.** ZAP parsers were validated on real ZAP 2.17.1 output from a local synthetic target (15 alerts, 52 instances; JSON/XML equivalent; 3 informational alerts classified as observations). This is **not** validation on an internet application.
- **AI evaluation pending.** FakeProvider safeguard tests pass, but live Groq schema-valid rate, latency, cost, and quality remain pending human Gate E verification. Recorded AI samples are not live model results.
- **Correlation is heuristic.** Scores are heuristics, not probabilities. `Confirmed` is never automatic; it requires an eligible direct indicator, score threshold, analyst reason, and approval.

## Platform

- **Streamlit Community Cloud constraints.** The app is designed for Cloud Free limits: no background workers, no scanners, no durable local filesystem, synchronous operations, and a 20 MiB upload cap.
- **Memory limit unknown.** Human-supplied Cloud load tests (50,000 benign synthetic CLF rows, ADR-001) measured peaks of 565,556 KiB and 788,280 KiB RSS with after-cleanup values of 506,332 KiB and 690,552 KiB. The app survived these runs, but the provider's memory limit/upper bound is unknown; RSS readings are observations.
- **Event caps.** The project cap is 50,000 unique normalized events; a single import is separately bounded at 100,000 rows. These are application safety limits, not provider guarantees.
- **Session persistence.** Session data is in-memory and lost on restart/reboot. Work must be exported as a Project Bundle.

## Security model

- **No active scanning.** The platform imports evidence; it does not perform network scanning, exploitation, or defensive blocking.
- **Secrets handling.** Secrets are supplied via Streamlit secrets/environment variables and must not be committed or logged. AI payloads are redacted and consent-gated.
- **Bundle integrity is not authenticity.** Project Bundle SHA-256 detects accidental corruption/tampering in transit/storage but is **not** a cryptographic signature and does not prove origin.
- **Imported approvals are downgraded.** Imported bundle records are treated as imported data; audit history is labeled unverified and approval-bearing states require local analyst review/controls rather than blind trust.
- **Share-safe is pseudonymization, not anonymization.** Share-safe exports pseudonymize identifiers and omit reversible mappings, but sensitive context may still exist in included evidence excerpts.

## References

- [EVALUATION.md](EVALUATION.md)
- [ADR-001-platform-limits.md](ADR-001-platform-limits.md)
- [TEST_REPORT.md](TEST_REPORT.md)
- [STATUS.md](STATUS.md)
