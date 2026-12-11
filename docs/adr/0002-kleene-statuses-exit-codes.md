# ADR 0002: Three-valued logic, four statuses, fixed exit codes

Status: accepted (v0.1.0)

## Context
An excuse can be shown true, shown false, or be impossible to decide from the evidence at hand. Two-valued tools have to pick a side for the third case, and they usually pick "fine".

## Decision
- Premises evaluate to Kleene strong three-valued logic: `true`, `false`, `unknown`. Truth tables are Verdict's (`internal/logic`), reimplemented without Verdict's not_affected proof selection. The zero value is `unknown`, so a missed assignment fails closed.
- An exception's premises combine with `all_of` by default; `require:` allows `all_of`, `any_of`, `not`.
- Statuses: `HOLDS` (true), `BROKEN` (false), `UNVERIFIED` (unknown), `EXPIRED` (past `expires_at`, which wins over the others). A date-only expiry is valid through that whole UTC day.
- Exit codes: `0` everything stands; `1` a premise is broken or an exception expired; `2` an exception is unverified past grace (ADR 0004); `3` usage, register or I/O error. `--fail-on` limits which `severity_if_broken` values count. `diff` exits 1 when a change newly worsens an exception at or above `--fail-on` (default `high`).

## Consequences
CI can tell "the excuse died" (1) from "we cannot tell any more" (2). `EXPIRED` is an addition to the three statuses in the original brief because an expiry date is part of most real waivers.
