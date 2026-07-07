# Contributing to DataSentry

Thanks for considering a contribution. DataSentry is a security tool with a deliberately
small surface — most of the guidance below exists to keep it that way.

## Before you start

- **A signed CLA is required before any pull request is merged.** See [CLA.md](CLA.md)
  for the text and why it exists (DataSentry is dual-licensed; the CLA keeps that
  possible). Signing happens via cla-assistant on your first PR — a bot will prompt you.
- For anything beyond a small fix, open an issue first and agree on the approach. PRs
  that expand scope without prior discussion may be declined regardless of quality.
- Security problems do **not** go through issues or PRs — see [SECURITY.md](SECURITY.md).

## Ground rules

- **Stdlib only.** `scripts/datasentry.py` must run anywhere `python3` exists. PRs that
  add a runtime dependency, a `pyproject.toml`, or a build step will be declined.
- **Fail-closed is non-negotiable.** Any change to error handling keeps the default
  posture: on engine failure, data is suppressed, never passed through.
- **Surgical diffs.** Every changed line traces to the stated purpose of the PR. No
  drive-by refactors or formatting sweeps.

## Running the tests

```
python3 tests/test_datasentry.py
```

The full subprocess-level suite, no dependencies. The tests invoke the hook script
exactly as Claude Code does (JSON payload on stdin). Every behavior change needs a test;
every new rule needs at least one positive and one negative case.

## Contributing a rule

**Scope:** the free tier redacts *secrets* — tokens, keys, credentials with published,
stable formats. Rules for regulated data (PII, financial, healthcare, government
identifiers, network topology) are out of scope and will be declined — that problem
class needs validation and audit infrastructure regex alone can't provide; see
[docs/rule-scope.md](docs/rule-scope.md).

Rules live in `rules/rules.json`. Each rule is:

```json
{
  "id": "kebab-case-id",
  "name": "Human-readable name",
  "category": "cloud|devops|saas|ai|credentials|database|auth|web3",
  "severity": "critical|high|medium|low",
  "pattern": "regex, Python re syntax",
  "noisy": false
}
```

- **False positives are the enemy.** A rule that redacts innocent output destroys trust
  in the whole tool. Read the "deliberately excluded" table in the README before
  proposing a broad pattern. High-FP patterns must carry `"noisy": true` (active only
  at the `paranoid` level).
- **Test fixtures must be fake — and must NOT match the allowlist.** The engine never
  redacts values matching the built-in allowlist, so a positive redaction case built
  from a value containing `example`, `sample`, `dummy`, or `changeme` will always fail.
  Build realistic-shaped fixture values by runtime concatenation, as the existing tests
  do (e.g. `"ghp_" + "A1b2C3d4" * 5`). Allowlist markers are for prose/documentation
  examples only — never in test fixtures. Never commit a real credential, even a
  revoked one.
- `severity` decides which protection levels activate the rule (`essential` = critical
  only; `standard` adds high; `paranoid` adds medium/low and noisy-flagged rules).

## Commit style

Conventional Commits: `<type>(<scope>): <subject>` — imperative, lowercase, ≤50 chars.
Types: `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`.

## License

DataSentry is GPL-3.0. Your contributions are licensed under GPL-3.0 to the public, and
under the terms of the [CLA](CLA.md) to the project owner.
