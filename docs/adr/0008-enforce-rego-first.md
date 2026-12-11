# ADR 0008: Guardrails start with OPA Rego over Terraform plans

Status: accepted (v0.1.0)

## Decision
`caveat enforce --as rego` emits one Rego v1 module (`package caveat.guardrails`, `deny contains msg if ...`) for the `tf.sg_no_public_ingress`, `tf.resource_private` and `tf.attr_equals` premises. Input is `terraform show -json` plan output, so it works with `opa eval` and `conftest test --namespace caveat.guardrails`. Every deny message names the premise and the exceptions resting on it.

Other kinds are listed as skipped. AWS SCP and Kyverno templates from the design notes are deferred.

## Consequences
CI evaluates the generated policy with OPA 1.0.0 against both demo plans: no denies on `main`, exactly the two expected denies on PR #214. The Rego checks configuration in the plan; it shares the limits of the Terraform kinds (no full network reachability).
