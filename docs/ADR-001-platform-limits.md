# ADR-001: Platform Limits

**Status:** P0-5 research complete  
**Verified on:** 2026-12-12  
**Decision scope:** Record official documentation findings; no platform code or blueprint changes in this ADR.

Each evidence link was checked on the date above. `UNKNOWN` means the named official source does not establish a current, fixed value or the account-specific detail needed; no number is inferred.

## 1. Streamlit Community Cloud Free

**Decision — PARTLY VERIFIED; current allocated RAM/CPU UNKNOWN.** Use Community Cloud's GitHub-backed deployment. Keep the project’s 20 MB per-file upload cap as an application setting. Treat the 800 MB RAM figure as an internal design target, not as a documented provider quota. Expect hibernation after inactivity and plan to redeploy on an actively supported Python version.

**Evidence — checked 2026-12-12.** [Community Cloud resource and hibernation documentation](https://docs.streamlit.io/deploy/streamlit-community-cloud/manage-your-app) publishes approximate CPU resources of 0.078–2 cores and memory of 690 MB–2.7 GB, explicitly dated “as of February 2024”; it says limits may change at any time. Therefore, these are historical approximate figures, not a verified current allocation for this app. The same page says apps without traffic for 12 hours sleep. [Deployment docs](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy) state all released Python versions still receiving security updates are supported, and Python 3.12 is the default; a version can be selected during deployment. [Sharing docs](https://docs.streamlit.io/deploy/streamlit-community-cloud/share-your-app) confirm app privacy inherits GitHub repository privacy, private apps can use an email viewer list, and only one private app is allowed per account. [Upload configuration docs](https://docs.streamlit.io/develop/api-reference/configuration/config.toml) set `server.maxUploadSize` to 200 MB by default; [the Cloud upload guidance](https://docs.streamlit.io/knowledge-base/deploy/increase-file-uploader-limit-streamlit-cloud) says configure it in the repository’s `.streamlit/config.toml`. [Dependency docs](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/app-dependencies) require a Python requirements file for app dependencies, recommend `requirements.txt`, and say Streamlit itself is preinstalled unless a version needs pinning. [Manage app docs](https://docs.streamlit.io/deploy/streamlit-community-cloud/manage-your-app) recommend pinning Streamlit to avoid unplanned upgrades. Exact current CPU/RAM allocation for a specific Free app: **UNKNOWN**.

**Impact on our design.** Keep `server.maxUploadSize = 20` as a stricter project cap. Keep Python 3.12 selected and pin runtime dependencies. Use a private GitHub repository and viewer allowlist if private access is needed; limit is one private app. Project Bundle export/import remains necessary because the app sleeps and session state is not durable. Measure memory on the deployed app instead of treating 800 MB as a guaranteed Cloud ceiling.

## 2. Groq Free tier

**Decision — model catalog and schema modes VERIFIED; free-plan model eligibility and exact account rate limits UNKNOWN.** Use a model adapter and make the selected model configurable. The official docs’ current static catalog is listed below; query the Models API at deployment/runtime for the live account model list. Do not set retry or throughput assumptions from Developer plan numbers.

**Evidence — checked 2026-12-12.** Groq’s [Supported Models](https://console.groq.com/docs/models) page lists these production model IDs: `llama-3.1-8b-instant`, `llama-3.3-70b-versatile`, `openai/gpt-oss-120b`, `openai/gpt-oss-20b`, `whisper-large-v3`, `whisper-large-v3-turbo`; and preview IDs: `canopylabs/orpheus-arabic-saudi`, `canopylabs/orpheus-v1-english`, `meta-llama/llama-prompt-guard-2-22m`, `meta-llama/llama-prompt-guard-2-86m`, `meta-models/muse-spark-open`, `minimaxai/minimax-m2.7`, `openai/gpt-oss-safeguard-20b`, `qwen/qwen3.8-27b`. The page says the Models API returns the live list. Catalog inclusion does not establish Free-tier entitlement; which of these are enabled for a given Free account is **UNKNOWN**.

The [rate limits page](https://console.groq.com/docs/rate-limits) defines RPM, RPD, TPM, and TPD, but states exact current limits are available on the organization’s Limits page and may vary. Its documentation also notes a Free Plan Limits selector, but the retrievable table here exposes Developer-plan values only. Free-tier RPM/TPM/daily limits for this project: **UNKNOWN**. No Developer-plan values are substituted for them.

The [Structured Outputs guide](https://console.groq.com/docs/structured-outputs) lists strict JSON Schema mode for `openai/gpt-oss-20b`, `openai/gpt-oss-120b`, `qwen/qwen3.8-27b`, and `meta-models/muse-spark-open`. Best-effort schema mode is listed for those four plus `openai/gpt-oss-safeguard-20b`. Other models can use JSON Object mode, which guarantees JSON syntax but not schema adherence. Strict mode requires every property to be required and `additionalProperties: false`; structured outputs do not support streaming or tool use.

**Impact on our design.** Treat LLM as optional and preserve the no-key deterministic workflow. Validate every response against Pydantic schemas and evidence-ID rules. Make requests small, bounded, and resilient to 429 responses; read live rate-limit headers and account Limits settings during deployment. Use strict structured output only for a supported model, otherwise validate best-effort JSON locally.

## 3. Streamlit version and agent skills

**Decision — VERIFIED.** Pin Streamlit to `1.68.0` based on the latest stable release listed on the check date. The Streamlit agent skills are bundled in the package.

**Evidence — checked 2026-12-12.** [Streamlit release notes](https://docs.streamlit.io/develop/quick-reference/release-notes) identify **1.68.0**, released December 1, 2026, as latest. The same notes say Streamlit bundles developing-with-streamlit skills in its pip package beginning with 1.58.0 and that those skills update with Streamlit.

**Impact on our design.** Pin `streamlit==1.68.0` in the deployment requirements, then use the skills bundled with that installed version. Recheck the release notes before pinning if implementation starts on a later date.

## 4. ZAP traditional reports

**Decision — VERIFIED.** Support the traditional JSON and XML report shapes and the documented field names below.

**Evidence — checked 2026-12-12.** ZAP’s [report template list](https://www.zaproxy.org/docs/desktop/addons/report-generation/templates/) identifies `traditional-json` and `traditional-xml`. The [Traditional JSON sample](https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json/) has `site[]` → `alerts[]` → `instances[]`; alert fields include `pluginid`, `alert`, `name`, `riskcode`, `confidence`, `solution`, `reference`, `cweid`, and `wascid`; instance fields include `uri`, `method`, `param`, `attack`, and `evidence`. The [Traditional XML sample](https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-xml/) has root `OWASPZAPReport`, then `site` → `alerts` → `alertitem` → `instances` → `instance`, with corresponding element names such as `pluginid`, `alert`, `name`, `riskcode`, `confidence`, `uri`, `method`, `param`, `attack`, and `evidence`.

**Impact on our design.** The existing ZAP JSON/XML parser scope matches the official structures. Keep bounded, safe XML parsing and tolerate optional fields and multiple instances per alert.

## 5. Loghub Apache and OpenSSH dataset terms

**Decision — VERIFIED.** Loghub does not grant an Apache-2.0 license to these datasets. Its collection-level notice allows research/academic use subject to attribution and preservation of its notice.

**Evidence — checked 2026-12-12.** The Loghub [LICENSE](https://github.com/logpai/loghub/blob/master/LICENSE) says datasets are freely available for research or academic work; users/distributors must refer to the Loghub repository, cite the Loghub paper where applicable, and include the notice in dataset copies. The [Apache dataset README](https://github.com/logpai/loghub/blob/master/Apache/README.md) identifies its Apache server error log; the [OpenSSH dataset README](https://github.com/logpai/loghub/blob/master/OpenSSH/README.md) identifies lab-collected OpenSSH logs. Both are in the collection covered by that license notice. Loghub also says logs are not sanitized/anonymized wherever possible.

**Impact on our design.** Use these fixtures only for academic/research evaluation; retain the Loghub notice and citation in any redistributed dataset copies. Inspect and sanitize records before displaying or sending any data to an LLM.

## Design changes required

- **Addendum §1 — RAM budget:** amend the wording so `≤800 MB peak` is explicitly an internal engineering target, not a verified Streamlit Free allocation. The only published figures found are approximate historical values (690 MB minimum–2.7 GB maximum, as of February 2024); current per-app allocation remains unknown. Require measurement against the deployed app before treating a budget as accepted.
- **Addendum §1 — privacy:** replace “Public by default” with the documented rule: app privacy inherits GitHub repository visibility; a private app supports email-invited viewers, with one private app per account. No change is required to the intentional 20 MB upload cap; it is configurable app policy, not a verified Cloud hard limit.
- **No other Addendum amendment identified from the verified items.** Streamlit’s released Python support includes the selected 3.12; structured LLM calls remain optional; ZAP formats align; Loghub terms add attribution and research-use constraints for those fixtures.
- 2026-12-13: Streamlit==1.68.0 bundles official developing-with-streamlit agent skills under site-packages/streamlit/.agents/skills/developing-with-streamlit (confirmed by package folder and discover.py); references available for UI work.

## Gate B automation observations (2026-12-18)

- `main` was pushed through `ca8a8e3`; the initial sandbox DNS failure was resolved by retrying with network authorization. Existing tags and `gate-b-candidate` were pushed. GitHub Actions run `50168034342` passed its quality job (Lint and Test). The app probe returned `HTTP/1.1 303 See Other`, a Streamlit authentication redirect.
- One authorized Nmap invocation was attempted. DNS resolution for `scanme.nmap.org` failed and zero hosts were scanned; its empty/error report was discarded and does not count as a real sample. Docker is unavailable, so the passive ZAP baseline was skipped. Real Nmap/ZAP parser validation remains open.
- Settings includes an isolated 50,000-row diagnostic using the production CLF parser and detection engine with a temporary in-memory store.
- **Cloud memory result supplied by the human (50,000 benign synthetic CLF rows):** parse 5.994 s; detection 0.956 s; 0 alerts; RSS before 293,232 KiB; RSS after detection and peak 673,888 KiB; RSS after cleanup 652,384 KiB. This is evidence recorded for Gate B, not human verification of Gate B; the gate remains unchecked.

## Groq structured output (2026-12-18)

**VERIFIED** at [Groq Structured Outputs](https://console.groq.com/docs/structured-outputs).
The docs list strict schema support for selected models and best-effort schema
support for a wider set. JSON object mode is available for other models and
requires application validation. Streaming and tool use are unavailable with
structured outputs. Model names remain configurable through secrets. The client
falls back to JSON object mode when the selected model rejects schema mode.

## CLF 50,000-row local variance (2026-12-18)

The isolated slow test was run three times sequentially on Windows/Python 3.12.10,
without coverage or competing test processes. Parser timings were 18.449 s,
18.236 s, and 17.953 s (median 18.236 s); each run reported a 209.1 MiB traced
peak. The full-suite run earlier in this audit measured 58.789 s and 208.9 MiB,
exceeding the test's 30-second budget. The isolated median is under budget and
the allocation peak was consistent; this indicates machine/load variance, so no
parser code or safety cap was changed. Re-run the isolated test before treating
a future isolated timeout as a deterministic regression.

## 50,000-row parse-to-detection memory profile (2026-12-20)

An isolated Windows/Python 3.12 run used the production CLF parser, temporary
in-memory EventStore, full project DataFrame, and detection rules. It parsed and
committed 50,000 rows in 3.567 s and 5.833 s respectively; detection took
0.562 s and produced 0 alerts. RSS was 88.7 MiB before generation, 290.9 MiB
after parsing, 408.7 MiB after EventStore commit, 447.7 MiB after DataFrame
creation, 465.4 MiB after detection (466.9 MiB peak), and 191.4 MiB after
cleanup and `gc.collect()`. The DataFrame used 21,055,477 bytes by
`memory_usage(deep=True)`.

Baseline DataFrame memory by column (bytes):

| Column | Bytes | Column | Bytes |
|---|---:|---|---:|
| `source_id` | 3,600,000 | `project_id` | 1,650,000 |
| `asset_id` | 1,650,000 | `ua` | 1,412,500 |
| `dest_port` | 1,200,000 | `src_port` | 1,200,000 |
| `user` | 1,200,000 | `query` | 1,200,000 |
| `action` | 1,000,000 | `id` | 1,000,000 |
| `src_ip` | 928,400 | `source_type` | 900,000 |
| `protocol` | 800,000 | `uri` | 758,327 |
| `outcome` | 750,000 | `method` | 550,000 |
| `dest_ip` | 406,250 | `ts` | 400,000 |
| `status` | 400,000 | `assessment_activity` | 50,000 |

The top three columns are `source_id`, `project_id`, and `asset_id` (the latter
two tie); `ua`, `user`, and `query` are also repeated-string costs. The parser
held the complete decoded text, an `(event timestamp, line number, event)` tuple
per row, and a second sorted event list. EventStore's in-memory repository
deep-copies each event on save, so retaining the parser result duplicates the
event objects through detection. DataFrame construction built columns for every
project before filtering; detection also forms per-rule masked DataFrame
subsets, and the distinct-count path copies its two required columns. These are
the measured optimization targets; safety caps remain unchanged.

### Optimized 50,000-row run

The same isolated local diagnostic after the memory changes parsed 50,000 rows
in 3.659 s and reported 0 alerts. Its detection timing was 1.056 s including
rule loading and projected DataFrame creation. RSS was 88.6 MiB before the run,
282.8 MiB after parsing, 406.0 MiB after EventStore commit, 282.2 MiB after
projected-frame creation, 292.0 MiB after detection, 408.0 MiB peak, and
169.8 MiB after cleanup. Compared with the baseline profile, RSS after
detection fell by 173.4 MiB, peak by 58.9 MiB, and post-cleanup RSS by
21.6 MiB. These are local process measurements, not Cloud limits.

The detector frame contains only 13 required columns and uses 4,328,692 bytes
by `memory_usage(deep=True)` (79.4% below the baseline full frame). The largest
remaining columns are `dest_port` (1,200,000 bytes), `id` (1,000,000), and
`src_ip` (928,400); repeated `uri`, `ua`, `asset_id`, `outcome`, `action`,
`query`, and `user` each use about 50 KB as categories. The parser now decodes
line-by-line, appends each validated event directly to one list, sorts that
list in place, and reuses up to 2,048 repeated URI/query/user-agent/method
strings per parse. The load test drops the parser result and raw bytes before
building the detector frame, then deletes remaining objects and runs
`gc.collect()` after detection. Project filtering happens before DataFrame
construction; rule-driven projection omits unused `project_id` and `source_id`
columns. MITRE resource caches are limited to one entry each. None of the
upload, row, line, field, or detection safety caps were weakened.

## Project event cap (2026-12-20)

Set the project-wide unique-event cap to 50,000 until deployed Cloud memory has
been re-measured after optimization and the provider's current allocation is
known. The supplied 50,000-row Cloud diagnostic reached 673,888 KiB peak RSS
and still used 652,384 KiB after cleanup, so retaining the previous 100,000
project cap would allow twice the already-measured workload. This does not
assume memory scales linearly. The parser's separate 100,000-row per-import
limit remains unchanged; EventStore rejects any import that would exceed the
project's remaining capacity before saving any events.

## Cloud load test after optimization (2026-12-22)

The human ran the deployed Cloud diagnostic twice with 50,000 synthetic CLF rows. Run 1 used a fresh process. Run 2 continued in the same process with the demo loaded (3,876 events and 2 findings).

| Run | RSS before | RSS after detection / peak | RSS after cleanup | Parse | Detection | Alerts |
|---|---:|---:|---:|---:|---:|---:|
| 1 — fresh process | 200,800 KiB | 565,556 KiB | 506,332 KiB | 5.597 s | 1.006 s | 0 |
| 2 — same process, demo loaded | 508,720 KiB | 788,280 KiB | 690,552 KiB | 5.804 s | 1.002 s | 0 |

Run 2 began at 508,720 KiB, close to Run 1's 506,332 KiB post-cleanup reading. The increment from each run's starting RSS to peak fell from about 356 MiB in Run 1 to 273 MiB in Run 2. About 298 MiB remained resident after Run 1 relative to its starting RSS; this is allocator retention and is not evidence of a leak. The app completed the second run at a peak of 788,280 KiB (about 769.8 MiB). This demonstrates the tested app survived a roughly 770 MiB peak; the Cloud memory limit is at least that high for this observed run, while its upper bound remains unknown.

**Decision — retain the 50,000-event project cap.** The 769.8 MiB peak is in the 600–800 MiB acceptance band. The margin to the internal 800 MiB target is thin, so do not raise the cap; post-cleanup RSS also remained elevated at 690,552 KiB after Run 2. No safety limit was changed.

**Follow-up diagnostic (2026-12-22).** After these Cloud readings, the app added
best-effort garbage collection and Linux/glibc `malloc_trim` after imports and
detection. Diagnostics now reports RSS both after cleanup and after the trim
attempt. The Cloud measurements above predate this helper and do not establish
its effect; they remain the evidence for retaining the 50,000-event cap.
