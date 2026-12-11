# Security policy

Caveat is an offline evaluator. It is not a security boundary by itself: the evidence files are caller-supplied, and v0.1 has no authentication, no signed receipts and no live collectors. See [THREAT_MODEL.md](THREAT_MODEL.md).

## Reporting a vulnerability

Use GitHub private vulnerability reporting on `uddeshya-world/caveat` (Security tab → "Report a vulnerability") if it is enabled. If it is not, open a public issue that describes the defect without exploit payloads and without data from a real environment.

Include the commit or version, a minimal register and evidence that trigger the bug, and whether you think it can produce a **false HOLDS** (an excuse reported as holding when it does not). Those are the highest-priority bugs.

## In scope

- Any input that makes a premise true without evidence that proves it: a parser accepting the wrong format, absence treated as proof without `complete`, unknown values treated as true, stale evidence treated as fresh.
- A closed-world gap in a kind that its documentation claims to cover (for example an IPv6 or standalone-rule path that `tf.sg_no_public_ingress` misses).
- An exit code that reports success when an exception is broken, expired or unverified past grace.
- Generated Rego that allows a plan which breaks the premise it was generated from, within the documented scope.
- Any network call during `check`, `diff`, `report`, `enforce`, `lint` or `bench`.
- A committed file containing a real secret or private data.

## Out of scope

Trusting a local evidence file (documented), and paths a kind's documentation lists as not covered. Feature requests for new kinds are welcome as issues.

## Supported versions

The latest release and `main`.
