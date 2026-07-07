# Marketplace Listing Assets

Copy-paste assets for directory submissions. Keep this file in sync with
`.claude-plugin/plugin.json` — the manifest is the source of truth for name, version,
and keywords. This file deliberately carries no rule/test counts — `README.md` is the
single counted location.

## Short description (≤160 chars)

> Warp-style secret redaction for Claude Code. Deterministic hooks block prompts with
> secrets and redact tool outputs before the model sees them.

## Long description

> DataSentry keeps secrets out of your model context. It runs as a deterministic hook —
> not a model instruction — on every prompt and every tool call, in every session.
>
> - **Tool outputs are redacted before the model sees them** — stable placeholders like
>   `[DS:aws-access-key-id:3fa1]` replace matched values in Read, Bash, Grep, and MCP
>   tool results.
> - **Prompts containing secrets are blocked** with a clear recovery message (hooks
>   cannot rewrite prompt text, so blocking is the honest option).
> - **Curated rules** with severity-tiered protection levels (`essential` →
>   `paranoid`), per-category overrides, custom rules, and a value allowlist.
> - **Fail-closed by default** — if the engine errors, data is suppressed, not leaked.
> - **Audit log** records rule IDs and counts only — never secret values.
> - Stdlib-only Python: no dependencies beyond `python3` on PATH.
>
> Honest limitation up front: regex redaction is hygiene, not a security boundary. The
> README documents exactly what DataSentry does not do.

## Metadata

- **Name:** DataSentry
- **Category:** security
- **Keywords:** security, secrets, redaction, privacy, hooks, compliance
- **Install:** `/plugin marketplace add CaptainASIC/datasentry` then
  `/plugin install datasentry@datasentry`
- **License:** GPL-3.0
- **Author:** Captain ASIC — https://github.com/CaptainASIC

## Submission checklist (owner-executed)

Flows below were not verified at draft time — check each site's current process when
submitting.

- [ ] https://claudecodeplugins.io — locate current submission flow (site footer /
      GitHub org); submit short description + repo URL.
- [ ] https://claudemarketplaces.com — same: locate submission flow, submit.
- [ ] Check whether an official Anthropic plugin directory accepts community
      submissions at submission time; if so, submit there first.
- [ ] After each listing goes live: add its badge/link to README "Install" section
      (separate follow-up commit, not this PRP).
- [ ] Record listing URLs + submission dates in this file under a "Live listings"
      heading.
