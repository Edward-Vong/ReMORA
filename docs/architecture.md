# ReMORA Architecture

## Overview

ReMORA (Reconnaissance Misdirection through Obfuscated Reality Assignment) is
an SDN research prototype for studying client-specific visibility distortion in
web reconnaissance settings.

The project keeps the underlying network stable while changing what each
client can observe.

## Runtime layers

### Legacy static baseline

```text
PacketIn -> TrustManager -> VisibilityManager -> ServiceManager -> FlowManager -> OpenFlow rules
```

This remains the default enforcement path.

### Passive adaptive pipeline

```text
Observation -> RuntimeContext -> WebFeatureExtractor -> RiskEngine -> PolicyEngine -> PolicyResolver -> VisibilityEngine -> calibration / timelines
```

This pipeline computes adaptive state and comparison data. It remains passive
unless a future phase explicitly enables adaptive enforcement.

### Adaptive enforcement boundary

```text
PolicyDecision -> VisibilityEngine -> OpenFlowVisibilityAdapter
```

The adapter translates abstract visibility actions into OpenFlow-oriented
enforcement plans. The live controller still falls back to the legacy path when
adaptive enforcement is disabled or unavailable.

## Module responsibilities

### controller.py

- Ryu entry point
- packet handling glue
- legacy enforcement orchestration
- passive adaptive audit and calibration hooks

### trust_manager.py

- loads legacy/static baseline trust configuration
- resolves compatibility labels such as `trusted`, `unknown`, and `suspicious`

`TrustManager` is a legacy/static-baseline compatibility component, not the
adaptive trust engine.

### visibility_manager.py

- loads static visibility policy definitions
- resolves legacy and methodology-aligned profile names

### service_manager.py

- loads service definitions
- resolves logical service targets to concrete service metadata

### flow_manager.py

- installs and manages OpenFlow enforcement helpers

### WebFeatureExtractor

- owns HTTP-specific feature extraction
- may keep per-client in-memory observation history
- must not mutate `ClientState`
- must keep duplicate observations from double-counting
- must keep feature values clamped to `0.0-1.0`

### RiskEngine

- consumes `NormalizedFeatureSet`
- computes risk from normalized features only
- must not inspect raw HTTP protocol details

### PolicyEngine

- consumes risk and client state
- selects a policy level
- must not know HTTP implementation details

Adaptive decision logic belongs to `RiskEngine` and `PolicyEngine`, not
`TrustManager`.

### PolicyResolver

- maps policy decisions to logical visibility profiles
- keeps profile semantics abstract

### VisibilityEngine

- maps policy levels to abstract visibility actions
- uses logical targets only

### OpenFlowVisibilityAdapter

- converts abstract `VisibilityAction` objects into OpenFlow-oriented plans
- resolves logical targets through `ServiceManager` or an injected resolver
- must not compute risk or select policy
- must not mutate `ClientState`

### HTTPVisibilityAdapter

- converts abstract visibility actions into HTTP-layer behavior
- is the only module, besides `WebFeatureExtractor`, allowed to know HTTP
  response behavior

## Data contracts

### ReconObservation

- client_id
- timestamp
- protocol
- raw event metadata

### NormalizedFeatureSet

- client_id
- timestamp
- extractor_name
- behavior features
- temporal features
- optional context features

All feature values are normalized to `0.0-1.0`.

### RiskDecision

- client_id
- risk_score
- contributing_features
- timestamp

### PolicyDecision

- client_id
- previous_policy
- selected_policy
- reason
- timestamp

### VisibilityAction

- client_id
- action_type
- target_resource
- parameters
- timestamp

## Policy levels

Use these policy levels:

- `normal`
- `low_risk`
- `restricted`
- `high_risk`
- `deceptive`

Do not use `canary` as a policy level.

`canary` is a visibility action.

## Design invariants

- The physical infrastructure must not change during visibility manipulation.
- Visibility changes must be client-specific.
- Every client must maintain independent risk and policy state.
- Visibility decisions for one client must not affect another client.
- Risk must be computed from observable behavior only.
- The controller must remain orchestration-only.
- `ClientState` stores only current runtime state.
- Timeline history belongs to calibration bookkeeping, not `ClientState`.
- Feature extraction must not mutate `ClientState`.
- VisibilityEngine must output abstract actions, not protocol-specific responses.
- HTTP-specific response behavior belongs in HTTPVisibilityAdapter.
- HTTP-layer observations are collected from instrumented Mininet services.
- The controller does not parse HTTP payloads directly.
- The prototype does not use an HTTP proxy.
- Passive risk decay and policy recovery are separate from feature extraction.
- Recovery timing may be compressed for experiments, but timing values must
  remain explicit and configurable.

## Terminology

`TrustManager` is a legacy/static-baseline compatibility component. It is not
the adaptive risk or trust engine.

`RiskEngine`, `PolicyEngine`, and `PolicyResolver` own adaptive scoring and
selection. Static compatibility aliases are transitional and do not redefine
the adaptive semantics.

## Refactoring rules

When adding new behavior:

- Put protocol-specific observation logic in a feature extractor.
- Put protocol-specific response logic in a visibility adapter.
- Put scoring logic in `RiskEngine`.
- Put threshold and policy transition logic in `PolicyEngine`.
- Put action selection logic in `VisibilityEngine`.
- Keep the controller as glue code only.
