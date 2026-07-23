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
- `FeatureExtractor` is the generic observation-to-feature contract and the
  current implementation is `WebFeatureExtractor`
- `RiskEngine` is currently a stateless calculator; `RuntimeContext` and
  `ClientStateManager` own current mutable risk state
- `RiskDecayEngine` produces passive recovery decisions, and
  `RuntimeContext` applies them back to `ClientState`
- the passive recovery clean window uses the most recent qualifying
  reconnaissance timestamp, not benign HTTP traffic that never qualified as
  reconnaissance
- `PolicyEngine` is currently a stateless selector; `ClientState.previous_policy`
  provides transition context and `RuntimeContext` owns current policy state
- `PolicyResolver` maps selected adaptive policies to abstract visibility
  profiles and does not evaluate risk thresholds
- `VisibilityEngine` is currently a stateless planner; `OpenFlowVisibilityAdapter`
  translates abstract actions into concrete enforcement calls
- `ServiceManager` resolves concrete service endpoints, while
  `VisibilityEngine` stays on logical targets only
- `config/adaptive_visibility.yaml` now selects a runtime mode explicitly:
  `static_baseline`, `adaptive_passive`, or `adaptive_enforcing`
- when `adaptive_visibility.mode` is absent, the legacy
  `adaptive_visibility.enabled` key remains a compatibility fallback
- `config/trust_levels.yaml` and `config/visibility_policy.yaml` own the
  static baseline compatibility labels and visibility views
- `config/risk_engine.yaml`, `config/policy_engine.yaml`, and
  `config/visibility_engine.yaml` own the adaptive pipeline settings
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
4. `docs/controller.md` when working on runtime flow
5. `docs/adaptive-pipeline.md` when working on the observation-to-action path
6. `docs/manual-validation.md` for the human Mininet guide
7. `docs/implementation-status.md` for the current implementation snapshot

Then inspect the relevant source module before editing code.
