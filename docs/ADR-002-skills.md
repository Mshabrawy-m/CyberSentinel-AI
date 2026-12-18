# ADR-002: UI UX Pro Max usage

**Status:** Deferred; installation preview unavailable  
**Evaluated version:** `ui-ux-pro-max-cli` 2.15.0  
**Decision date:** 2026-12-18

The requested preview command, `npx ui-ux-pro-max-cli init --ai codex --dry-run`, exits with `unknown option '--dry-run'`. The CLI help also lists no dry-run option. No project-level or global installation was performed, so there is no installed skill folder or installed version to review. Installation is deferred until a preview-capable release can establish that the generated files are acceptable.

If installed later, use the skill only for the UX and chart checklists/domain searches described in [AGENTS.md](../AGENTS.md). `docs/DESIGN_GUIDE.md` remains authoritative; never run `--design-system` or adopt generated palettes, styles, or fonts.
