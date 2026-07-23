# ReMORA Architecture

## Overview

ReMORA is an SDN research prototype for client-specific visibility distortion
in a web-focused testbed. The network topology stays stable while the
controller changes what each client can observe.

## Canonical Architecture

```text
Legacy static baseline
PacketIn -> TrustManager -> VisibilityManager -> ServiceManager -> FlowManager

Adaptive HTTP pipeline
HTTP Observation -> ReconObservation -> FeatureExtractor -> RiskEngine
  -> RiskDecayEngine -> PolicyEngine -> PolicyResolver -> VisibilityEngine
  -> RemoraController -> OpenFlowVisibilityAdapter -> FlowManager
```

## Runtime Architectures

### Legacy static baseline

```text
PacketIn -> TrustManager -> VisibilityManager -> ServiceManager -> FlowManager
```

This is the default enforcement path. It remains the compatibility baseline
for the existing static visibility experiment and for the checked-in default
runtime mode.

### Adaptive pipeline

```text
HTTP Observation -> FeatureExtractor -> RiskEngine -> PolicyEngine
  -> PolicyResolver -> VisibilityEngine -> RemoraController
  -> OpenFlowVisibilityAdapter -> FlowManager
```

This pipeline computes adaptive state and planned visibility actions. It is
passive in `adaptive_passive` mode and may enforce only when
`adaptive_enforcing` is selected and the adapter reports real enforcement.

## Why Both Paths Exist

The repository preserves the legacy static path as a compatibility baseline
while the adaptive pipeline provides the research-facing scoring and planning
model. Both exist so the project can compare the established static behavior
against the methodology-aligned adaptive pipeline without changing the
underlying testbed.

## Compatibility and Separation

- `TrustManager` and `VisibilityManager` are legacy/static compatibility
  components.
- `RiskEngine`, `PolicyEngine`, `PolicyResolver`, and `VisibilityEngine`
  implement the adaptive decision pipeline.
- `RuntimeContext` owns the adaptive runtime state, calibration, timelines,
  and debug records.
- passive recovery uses qualifying reconnaissance timestamps to decide when a
  clean period has actually occurred
- `RemoraController` owns packet handling, PacketIn orchestration, and live
  OpenFlow enforcement.
- `OpenFlowVisibilityAdapter` is the boundary where abstract
  `VisibilityAction` objects become concrete enforcement calls.

## Where Responsibilities Start and Stop

### Legacy static path

- starts at PacketIn
- trusts legacy labels and static visibility mappings
- ends at FlowManager-installed OpenFlow rules

### Adaptive path

- starts at HTTP-layer observations
- ends at abstract visibility actions unless adaptive enforcing is enabled
- does not choose the legacy baseline enforcement path

### Controller

- handles PacketIn events
- owns the live datapath and packet context
- invokes the adaptive pipeline when configured
- decides whether to keep legacy enforcement or call the adapter

### RuntimeContext

- owns per-client runtime state
- owns calibration and timeline history
- records adaptive decisions
- never installs OpenFlow rules

## Module Responsibilities

### controller.py

- PacketIn glue
- runtime mode selection
- legacy enforcement orchestration
- HTTP ingestion and adaptive handoff

### trust_manager.py

- legacy trust labels and compatibility aliases
- static-baseline configuration lookup

### visibility_manager.py

- static visibility policy lookup
- compatibility and methodology-aligned profile aliases

### service_manager.py

- concrete service endpoint lookup
- service name, IP, MAC, port, and switch-port resolution

### flow_manager.py

- concrete OpenFlow helper operations
- visible, hidden, and deceptive forwarding helpers

### runtime/

- adaptive state ownership
- calibration
- debug exports
- enforcement planning

### features/

- observation-to-feature extraction

### risk/

- risk scoring and passive recovery

### policy/

- policy selection and policy-to-visibility resolution

### visibility/

- abstract visibility planning
- OpenFlow translation boundary

## Architectural Design Principles

1. Keep the controller as orchestration-only glue.
2. Keep observation, scoring, policy selection, planning, and enforcement in
   separate modules.
3. Keep adaptive decisions explainable through calibration and timelines.
4. Keep static compatibility labels transitional and clearly documented.
5. Keep OpenFlow-specific logic at the adapter boundary.
6. Keep HTTP parsing out of the controller.
7. Keep `ClientState` limited to current runtime state.
8. Keep experiment artifacts generated and reproducible.

## Terminology

`TrustManager` is a legacy/static compatibility component. It is not the
adaptive risk or trust engine.

Adaptive decision logic belongs to `RiskEngine` and `PolicyEngine`.

`VisibilityEngine` maps policies to logical visibility intent.

`OpenFlowVisibilityAdapter` translates abstract actions into enforcement
operations and reports whether enforcement was actually applied.

`FlowManager` owns the concrete OpenFlow helper methods.
