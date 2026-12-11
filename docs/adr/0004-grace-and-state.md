# ADR 0004: Grace periods need history, kept in a state file

Status: accepted (v0.1.0)

## Context
Evidence goes missing for boring reasons: an export job failed, a token expired. Reopening every exception the first night that happens creates noise; never reopening is the failure Caveat exists to prevent.

## Decision
- `caveat check --state .caveat/state.json --update-state` records, per exception, the time it last held and that evaluation's receipt digest.
- An `UNVERIFIED` exception is *within grace* while `now <= last_held + grace` (`grace` per exception, else `defaults.grace`, else 72h). Within grace it is reported but does not fail the run.
- With no state, or no entry for the exception, there is no grace: it has never been verified, so it is past grace. Fail closed.
- `approved_at` does not start a grace window. Approval is not verification.

## Consequences
Runs stay deterministic: the state file is an input and is included in the report's input digest. Teams that want "reopen immediately" set `grace: 0s`.
