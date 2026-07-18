# ReMORA Codex Context

Read this document before making code changes.

ReMORA is a research prototype for client-specific visibility distortion on a
web-focused SDN testbed.

Current priorities:

- legacy static visibility stays the default baseline
- `TrustManager` and `VisibilityManager` are legacy/static compatibility layers
- adaptive scoring lives in `RiskEngine`, `PolicyEngine`, and
  `VisibilityEngine`
- adaptive enforcement remains feature-flagged and off by default
- legacy labels such as `trusted`, `unknown`, and `suspicious` are
  compatibility names
- methodology-aligned labels such as `normal`, `low_risk`, `restricted`,
  `high_risk`, and `deceptive` are transitional aliases until enforcement
  semantics are finalized
- HTTP-layer observations are collected from instrumented services, not parsed
  directly in the controller

Start here:

1. `docs/architecture.md`
2. `docs/development.md`
3. `docs/methodology.md`

Then inspect the relevant source module before editing code.
