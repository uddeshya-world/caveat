# ADR 0006: No model in the core

Status: accepted (v0.1.0)

## Context
Turning a free-text justification ("it's behind the VPN") into a typed premise is the slowest step, and a model is good at it. Models also invent evidence; Cloudflare's post reports a model claiming an exploit "successfully executed" when nothing ran.

## Decision
- The binary contains no model client. Evaluation never calls a model.
- Drafting is optional and lives outside the core: a documented prompt and skill file (`docs/drafting-premises.md`, `integrations/skills/caveat-premise-drafter/SKILL.md`) that produce YAML from the closed kind catalogue.
- Drafted premises carry `provenance: model`. Until a person sets `ratified_by`, they evaluate as unknown (ADR 0003, rule 6), and `caveat lint` warns.

## Consequences
The design notes' `propose`, `ratify` and model "adequacy checker" commands are not in v0.1. Ratifying is editing one YAML field in a reviewed pull request, which gives an audit trail for free.
