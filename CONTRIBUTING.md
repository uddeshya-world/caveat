# Contributing to Caveat

Thanks for helping. The bar for every change is the same: **it must not create a false HOLDS** (an excuse reported as holding when it does not).

## Setup

```bash
go test ./...                 # Go 1.22+
go build -o caveat ./cmd/caveat && ./scripts/demo.sh
./caveat bench --strict bench/lapse.json
```

Install [OPA](https://www.openpolicyagent.org/docs/latest/#running-opa) to run the Rego tests locally; without it they are skipped (CI runs them).

## Adding a premise kind

1. Implement it in `internal/premise/` with `Validate` (reject unknown params) and `Eval`. Follow [ADR 0003](docs/adr/0003-evidence-rules.md): unknown for anything the evidence cannot settle; absence is proof only for complete sources.
2. Add the kind to the enum in `schema/caveat-register.schema.json`.
3. Unit tests for true, false and every unknown case.
4. At least one break scenario and one benign control in `bench/gen_lapse.py`; regenerate with `python3 bench/gen_lapse.py > bench/lapse.json`.
5. Document params and unknown cases in `docs/premise-kinds.md`.
6. If the kind can be enforced, add a Rego template in `internal/enforce` and a test against a real plan.

## Output changes

Terminal, Markdown, JSON, SARIF, OpenVEX and Rego outputs are golden-tested. After an intended change run `go test ./internal/cli -run TestGolden -update` and review the diff in your PR.

## Style

`gofmt`, `go vet`, no new dependencies without discussion, no network access in the core, explicit time (`--now`) in tests. Plain language in docs and messages: say what broke and what to do.

## Licence

By contributing you agree your contribution is licensed under Apache-2.0.
