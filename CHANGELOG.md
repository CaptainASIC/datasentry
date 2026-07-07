# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - 2026-07-08

### Removed

- **BREAKING: 19 regulated-data rules removed** — the entire `pii`, `financial`,
  `healthcare`, `government`, `enterprise`, and `network` categories (SSNs, payment
  cards, IBAN, medical record numbers, IP/MAC addresses, and more). The free tier is
  now **secrets-only**: 40 rules across 8 categories. Regex-only regulated-data
  detection creates false compliance confidence; those rules move to DataSentry
  Enterprise, where checksum validation and a signed audit trail back them. Full
  rationale, the complete removed-rule table, and how to re-add any old pattern via
  `custom_rules`: [docs/rule-scope.md](docs/rule-scope.md).
- **BREAKING: `strict` protection level removed** — with zero medium-severity bundled
  rules remaining it differed from `standard` by a single rule. The ladder is now
  `off` / `essential` / `standard` / `paranoid`. Legacy `"level": "strict"` configs
  fall back to `standard` automatically (delta: the low-severity `session-id` rule —
  set `paranoid` to regain it).
- `compliance` keyword dropped from the plugin manifest and listing assets — the free
  tier no longer claims compliance-adjacent coverage.

### Added

- `docs/rule-scope.md` — canonical statement of the secrets-only scope boundary:
  the one-sentence boundary, the three reasons behind the split, the removed-rule
  table, and the migration notes.
- Scope guards in the test suite: regulated-data shapes must pass through untouched
  at every level, `rules.json` is locked to the 8 secret categories, legacy `strict`
  configs must keep redacting, and `paranoid` must keep activating medium-severity
  custom rules. 30 tests total.

### Changed

- README protection-levels table, `/datasentry` wizard, and CONTRIBUTING.md reworked
  for the 4-level ladder and 8-category scope; contributions of regulated-data rules
  are now declined up front with a pointer to the rationale.

## [0.4.0] - 2026-07-07

### Added

- `CONTRIBUTING.md` — contribution guide: stdlib-only ground rules, how to
  contribute a rule (test fixtures must not match the built-in allowlist), and
  the CLA requirement.
- `CLA.md` — contributor license agreement; signing is handled by cla-assistant
  on a contributor's first pull request.
- `SECURITY.md` — private vulnerability reporting policy (GitHub security
  advisories; no public issues for security problems).
- `docs/listings.md` — marketplace listing assets and the owner submission
  checklist.
- README: DataSentry Enterprise teaser under the roadmap and a contributing
  pointer under Development.

### Changed

- README counts corrected: 59 rules (the `snyk-token` rule added in 0.3.0 was
  never reflected) and 28 tests.
- Version badge resynced to the release version — it had been stuck at 0.2.0
  while the manifests moved to 0.3.0.
- `rules/rules.json` ruleset `version` now tracks the plugin release version
  (was stuck at 0.1.0 since inception).

## [0.3.0] - 2026-06-20

### Added

- `snyk-token` rule (critical, devops) — redacts Snyk API tokens. Snyk tokens
  are bare UUIDs, so the rule anchors to the `snyk*token` key name to catch
  `SNYK_TOKEN=<uuid>` assignments without tripping on unrelated UUIDs.

## [0.2.0] - 2026-06-17

### Changed

- **Command is now `/datasentry` instead of `/datasentry:datasentry`.** Moved
  the command from `commands/datasentry.md` to a root `SKILL.md` with a
  `name: datasentry` frontmatter field. A plugin's root skill is its default,
  unnamespaced skill; only skills under `commands/`/`skills/` carry the
  `plugin:` prefix.
- Added `displayName: "DataSentry"` to `plugin.json` (shown in the `/plugin`
  picker; ignored by clients older than Claude Code v2.1.143).

### Added

- `/datasentry stats` — all-time audit summary (`--stats` mode on the engine):
  total secrets caught, redactions vs blocks, session count, time window, and
  the top rules tripped. Rule IDs and counts only — never secret values.
- `SessionEnd` hook prints a one-line per-session tally of what was redacted
  and blocked, for at-a-glance trust.
- CI now runs `claude plugin validate . --strict` to catch manifest and
  frontmatter schema regressions.

## [0.1.4] - 2026-06-11

### Changed

- Attribution corrected: the regex ruleset was authored by Captain ASIC for
  use with Warp ADE's custom-pattern settings — it is not Warp's ruleset.
  Only the redaction *approach* is inspired by Warp's feature. README and
  rules.json wording fixed.

## [0.1.3] - 2026-06-11

### Added

- `LICENSE` file (GPL-3.0 full text) — was declared but missing.
- SessionStart hook warns loudly when `python3` is absent from PATH —
  previously the hooks failed silently and redaction was inactive while
  appearing installed.
- GitHub Actions CI: manifest validation, rule compilation, full test suite.

### Fixed

- Prose-form secret mentions now detected: "my api key is sk-..." — spaced
  compounds ("api key" not just "api_key") and "is"/"was" separators in the
  generic API-key and password rules. Field-tested gap from first user test.

## [0.1.2] - 2026-06-11

### Fixed

- **Tool-output redaction silently failed for structured tool responses**
  (Read, Bash, and most built-in tools). The engine replaced structured
  `tool_response` objects with a JSON-dumped string; the harness drops
  `updatedToolOutput` when its type does not match the original response, so
  detection fired (additionalContext delivered) but the raw secret still
  reached the model. The replacement now preserves the original response
  shape. Verified end-to-end with live headless sessions on both Read and
  Bash paths.

## [0.1.1] - 2026-06-11

### Changed

- Blocked-prompt message made far more prominent (🛡️ banner, explicit "your
  message was NOT sent to the model", recovery instructions) — field testing
  showed users read a silent block as the app hanging.

## [0.1.0] - 2026-06-11

### Added

- Claude Code plugin: deterministic secret redaction via hooks.
  - `PostToolUse` hook redacts secrets from all tool outputs (`updatedToolOutput`) before the model sees them.
  - `UserPromptSubmit` hook blocks prompts containing secrets.
- Curated rule set (`rules/rules.json`): 58 rules ported and hardened from Captain ASIC's original enterprise privacy ruleset (written for Warp ADE), with id/name/category/severity metadata and `noisy` flags.
- Protection levels: `off`, `essential`, `standard` (default), `strict`, `paranoid`.
- `/datasentry` command: interactive wizard, `status`, `test`, `level <name>`, `off`.
- Config at `~/.claude/datasentry/config.json`: level, category overrides, custom rules, allowlist, fail mode (`closed` default), audit log.
- Stable per-value placeholders `[DS:<rule-id>:<hash4>]`.
- Audit log (rule IDs and counts only, never values) at `~/.claude/datasentry/audit.jsonl`.
- Marketplace manifest — install with `/plugin marketplace add CaptainASIC/datasentry`.
- Test suite: 21 subprocess-level tests (`tests/test_datasentry.py`).

### Changed

- Original Warp regex ruleset document moved from `README.md` to `docs/WARP.md`.
- Repository renamed `datasentry-mcp` → `datasentry`.

### Excluded (deliberately)

- Standalone CVV/MRN/dollar-amount/Base64/log-level patterns and proximity-based detection from the original document — unacceptable false-positive rates for an agentic coding tool. Rationale table in README.
