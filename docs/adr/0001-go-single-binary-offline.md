# ADR 0001: One Go binary, offline core

Status: accepted (v0.1.0)

## Context
Caveat re-checks the justifications behind accepted security risks. The people who run it (vulnerability management, GRC, platform and SOC engineers) need to run it in CI, on a laptop and in regulated or air-gapped estates. Its sibling project, Verdict, made the same choice.

## Decision
- A single static Go binary, `caveat`, built with `CGO_ENABLED=0 -trimpath`. Dependencies: cobra, yaml.v3, santhosh-tekuri/jsonschema (same set as Verdict).
- Core evaluation reads local files only. No network calls, no telemetry, no model calls. The evaluation time is an explicit input (`--now`); the engine never reads the clock.
- Same inputs give byte-identical output. Reports include SHA-256 digests of the register and every evidence file.

## Consequences
Collectors are "bring your own export" in v0.1 (ADR 0005). Anyone can reproduce a result from the files and the time. Live API collectors, when added, will write evidence files that the same offline core reads.
