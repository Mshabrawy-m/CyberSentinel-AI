# Design Guide — "built by a person who works in a SOC", not generated

Goal: calm, dense, readable ops tool. Identity comes from restraint, typography and copy — not decoration.

## Never (the AI-generated tells)
No emoji anywhere in UI chrome/headers/buttons. No gradients, glows, glassmorphism, neon-green-on-black "hacker" theme, purple/blue-violet accents, sparkle/"magic" icons. No centered hero blocks, no row of 4 identical rounded KPI cards with big icons, no drop-shadow stacks, no pie/3D charts, no "Welcome to the future of…" copy, no tooltips on everything, no title-case-everything.

## Palette (light default; tokens in `ui/theme/tokens.py` + CSS variables)
- bg `#F6F4EF` (paper) · surface `#FFFFFF` · sunken `#ECE9E1` · border `#D9D5CA` (1px hairlines instead of shadows)
- text `#1E2127` · muted `#5F6670` · ink/primary `#1E2A38` (buttons, active nav, focus)
- Severity is the ONLY colorful thing: critical `#9F1239`, high `#C2410C`, medium `#B7791F`, low `#3F6B8C`, info `#6B7280`. Severity colors are never reused for decoration.
- Evidence states: potentially related `#B7791F`, corroborated `#C2410C`, confirmed `#9F1239`, none `#6B7280`.
- Optional dark variant later; don't build it first.

## Type
IBM Plex Sans (UI) + IBM Plex Mono (IDs, IPs, hashes, timestamps, rule IDs) via CSS `@import`, with system fallbacks (`system-ui`, `ui-monospace`). Base 15px, scale 12/13/15/18/24 only. Sentence case. Numbers tabular (`font-variant-numeric: tabular-nums`). Headings modest, weight 600, no all-caps except tiny table-column labels.

## Layout
- 4/8px spacing scale; content left-aligned; max readable width for prose ~70ch; tables full width.
- Page header = title + one plain sentence saying what question the page answers + primary action on the right.
- Nav grouped into sections via `st.navigation`: **Assess** (Projects, Assets, Pentest, Vulnerabilities) · **Detect** (SOC Logs, Detections, Alerts, Incidents) · **Analyze** (MITRE, Red-to-Blue, AI Agents) · **Output** (Reports, Settings). Icons = Streamlit Material icons (`:material/…:`), monochrome, small.
- KPI strip: ONE bordered strip with thin dividers (label small/muted, value large/mono). Not separate cards.
- Tables first. Row click → detail panel/expander with evidence IDs. Sort + filter above table, severity chips left, ID column mono.
- Radius 3–4px max. Borders hairline. No animation except subtle state changes (≤150ms).

## Components
- Severity chip: small, square-ish, tinted background + dark text of same hue, uppercase 11px.
- Evidence ref: mono pill `EV-1a2b3c4d` that opens details; always visible next to any conclusion.
- Provenance label on every result block: `Deterministic · rule R004 v1` or `AI-generated · needs review` (AI blocks get a dashed left border; deterministic get solid).
- Banners: persistent but quiet — "Data is not saved on the server — export your project bundle." and "Use synthetic or sanitized data only."
- Charts (Plotly): same palette, light gridlines, direct labels, no legend if ≤3 series, bar/line/heatmap only, titles as plain statements ("Failed logins per hour").

## Copy (analyst voice, specific, short)
- Empty state tells the exact next step: "No log source bound to this asset. Import a web server log and pick this asset." Not "Nothing here yet!".
- Errors say what, where, and what to do: "Line 4,221 skipped: timestamp not in dd/Mon/yyyy format. 12 rows skipped in total — download list."
- Times: `2026-12-12 14:03 UTC` (+ relative "14 min ago" in muted text). Counts with thousands separators.
- Say "not proven", "unknown", "insufficient evidence" plainly; never inflate certainty.

## Streamlit implementation notes
- `.streamlit/config.toml` theme (base light, tokens above) + one `ui/theme/styles.css` injected once via a helper. Hide Deploy/menu with `toolbarMode = "minimal"`.
- Use `st.set_page_config(layout="wide")`, `st.navigation/st.Page`, `st.dataframe` with `column_config`, `st.status` for long jobs, `st.cache_*` for static data.
- Avoid fragile CSS selectors on Streamlit internals; prefer `data-testid` selectors, keep CSS < ~150 lines, and re-check after Streamlit upgrades.
- Before finishing any page: screenshot at 1440px and ~390px, check empty/error/loading states, check contrast.
