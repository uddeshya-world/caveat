#!/bin/sh
# Caveat 60-second demo. Run from the repo root: make demo
# Offline: reads only files in examples/demo. Evaluation time is fixed so
# the output (and every receipt digest) is reproducible.
set -eu
cd "$(dirname "$0")/.."
BIN=${CAVEAT:-./caveat}
[ -x "$BIN" ] || { echo "build first: go build -o caveat ./cmd/caveat" >&2; exit 3; }
R=examples/demo/caveat.yaml
NOW=2026-12-11T06:00:00Z
PR=examples/demo/evidence/terraform-pr214.plan.json
OUT=${DEMO_OUT:-demo-out}
COLOR=${COLOR:-auto}

if [ -t 1 ] && [ "$COLOR" != never ]; then B=$(printf '\033[1m'); N=$(printf '\033[0m'); else B=; N=; fi
step() { printf '\n%s== %s%s\n$ %s\n\n' "$B" "$1" "$N" "$2"; }

# expect CODE CMD...: run CMD, fail the demo if its exit code is not CODE.
expect() {
  want=$1; shift
  set +e; "$@"; got=$?; set -e
  if [ "$got" != "$want" ]; then echo "demo: expected exit $want, got $got: $*" >&2; exit 1; fi
}

step "1. Six accepted risks, each with the excuse it was approved on" "caveat lint $R"
expect 0 "$BIN" lint "$R"

step "2. Today, on main: every excuse still holds" "caveat check -r $R"
expect 0 "$BIN" check -r "$R" --now "$NOW" --color "$COLOR"

step "3. A coding agent opens PR #214 \"Add partner dashboard\". Caveat runs as a PR gate" "caveat diff -r $R --tf-plan $PR"
expect 1 "$BIN" diff -r "$R" --now "$NOW" --tf-plan "$PR" --color "$COLOR"

step "4. Suppose it merged anyway (or someone clicked it in the console). Nightly check" "caveat check -r $R --source tf=$PR"
expect 1 "$BIN" check -r "$R" --now "$NOW" --source "tf=$PR" --color "$COLOR"

step "5. Reports for the SOC, auditors and VEX consumers" "caveat report -r $R --source tf=$PR --out-dir $OUT"
expect 0 "$BIN" report -r "$R" --now "$NOW" --source "tf=$PR" --out-dir "$OUT"
printf '\nOpenVEX: '
grep -o '"status": "[a-z_]*"' "$OUT/caveat.openvex.json" | tr '\n' ' '
printf '\n(RA-101 Log4Shell flipped from not_affected to under_investigation; RA-104 still not_affected)\n'

step "6. Turn the two network excuses into guardrails, so the next PR is blocked by policy" "caveat enforce -r $R --premise P-BASTION-VPN-ONLY --premise P-ORDERS-PRIVATE --as rego -o $OUT/caveat-guardrails.rego"
expect 0 "$BIN" enforce -r "$R" --premise P-BASTION-VPN-ONLY --premise P-ORDERS-PRIVATE --as rego -o "$OUT/caveat-guardrails.rego"
if command -v opa >/dev/null 2>&1; then
  printf '\n$ opa eval -d %s -i %s data.caveat.guardrails.deny\n' "$OUT/caveat-guardrails.rego" "$PR"
  opa eval -f pretty -d "$OUT/caveat-guardrails.rego" -i "$PR" 'data.caveat.guardrails.deny'
else
  echo "(install opa to evaluate the guardrail against the plan)"
fi

# Reproducibility: the committed golden outputs must match byte for byte.
"$BIN" report -r "$R" --now "$NOW" --source "tf=$PR" --format json > "$OUT/report.check.json"
if [ "$("$BIN" version)" = "github.com/uddeshya-world/caveat dev" ]; then
  cmp testdata/golden/report-pr214.json "$OUT/report.check.json"
fi
printf '\n%sdemo ok%s: one pull request broke 2 premises and reopened 3 accepted risks; Caveat caught it before merge, with evidence for each.\n' "$B" "$N"
