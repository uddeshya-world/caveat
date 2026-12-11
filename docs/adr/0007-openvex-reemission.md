# ADR 0007: OpenVEX re-emission never says "affected"

Status: accepted (v0.1.0)

## Decision
An exception with a `vex:` block is re-emitted as an OpenVEX 0.2 statement:
- `HOLDS` → `not_affected`, with the original justification and impact statement, and the receipt digest in `status_notes`.
- `BROKEN`, `UNVERIFIED`, `EXPIRED` → `under_investigation`, with the broken or unknown premise and the receipt digest in `status_notes`.

Caveat never writes `affected`. A dead excuse means the original triage no longer stands and must be redone; it does not prove exploitability. Exploitability is Verdict's job.

Output is validated against the upstream OpenVEX JSON Schema embedded in the binary (the same copy Verdict ships). The document id is derived from the input digest, so reruns with the same inputs produce the same document.
