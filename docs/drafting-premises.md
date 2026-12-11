# Drafting premises with a model (optional)

The slow part of adopting Caveat is turning an existing justification ("SSH is only reachable over the VPN") into premises. A model can draft that. It can never decide whether a premise is true; the evaluator does that from evidence, and drafted premises are unknown until a person ratifies them ([ADR 0006](adr/0006-no-model-in-core.md)).

Nothing here is required, and the `caveat` binary contains no model client.

## The prompt

Use [integrations/skills/caveat-premise-drafter/SKILL.md](../integrations/skills/caveat-premise-drafter/SKILL.md) as an agent skill, or paste its body as a prompt together with:

1. the exception's justification text and finding,
2. the output of `caveat kinds`,
3. the `sources:` block of your register (ids, types, paths).

## Rules the prompt enforces

- Use only kinds from the catalogue and params documented in `docs/premise-kinds.md`. Never invent a kind.
- Every drafted premise gets `provenance: model` and no `ratified_by`.
- One premise per independent fact. "Behind the VPN and MFA is required" is two premises.
- When a fact has no evidence source, draft an `attest.human` premise with `ttl` of 30d at most and say so, or list it under "facts to export".
- Prefer the closed-world reading: "internal only" means every exposable resource for that service, by tag, not one load balancer by address.
- List what the premises do **not** cover (for example NACLs or a CDN in front of the service). A person decides whether that gap is acceptable.

## Ratifying

Review the YAML in a pull request. Edit as needed, then set `ratified_by: you@example.com` (keep `provenance: model` for the audit trail). `caveat lint` warns about every unratified model premise; `caveat check` treats them as unknown.
