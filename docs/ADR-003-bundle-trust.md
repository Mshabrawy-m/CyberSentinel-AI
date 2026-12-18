# ADR-003: Imported Project Bundle audit trust

**Status:** Accepted  
**Decision date:** 2026-12-18

The Project Bundle SHA-256 digest detects accidental changes to canonical bundle contents. It is not keyed or signed and therefore does not prove authenticity or prevent deliberate tampering.

Audit rows loaded from a bundle are retained as supplied but marked `imported=true` and `verified=false`. The Audit Log and audit CSV identify them as **Imported - unverified**. This labeling is provenance metadata, not cryptographic verification. Do not treat imported audit history as proof of who performed an action or when.

No signing key, signature format, or external trust service is introduced by this decision.
