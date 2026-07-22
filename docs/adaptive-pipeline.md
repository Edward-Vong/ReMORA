# Adaptive Pipeline

This document describes the passive/adaptive decision pipeline.

```text
ReconObservation
  -> FeatureExtractor
  -> NormalizedFeatureSet
  -> RiskEngine
  -> RiskDecision
  -> PolicyEngine
  -> PolicyDecision
  -> PolicyResolver
  -> VisibilityProfile
  -> VisibilityEngine
  -> VisibilityAction
  -> RemoraController
  -> OpenFlowVisibilityAdapter
  -> FlowManager
```

## Stages

### ReconObservation

- **Inputs:** controller-visible packet metadata or HTTP service observations
- **Outputs:** structured observation records
- **Ownership:** controller/runtime ingestion
- **Must not add:** scoring, policy, or OpenFlow behavior

### FeatureExtractor

- **Inputs:** `ReconObservation`, `ClientState`
- **Outputs:** `NormalizedFeatureSet`
- **Ownership:** observation interpretation
- **Must not add:** risk scoring or enforcement

### RiskEngine

- **Inputs:** `NormalizedFeatureSet`, `ClientState`
- **Outputs:** `RiskDecision`
- **Ownership:** risk scoring
- **Must not add:** HTTP parsing or OpenFlow logic

### PolicyEngine

- **Inputs:** `RiskDecision`, `ClientState`
- **Outputs:** `PolicyDecision`
- **Ownership:** thresholding and policy transitions
- **Must not add:** feature extraction or enforcement

### PolicyResolver

- **Inputs:** `PolicyDecision`
- **Outputs:** `VisibilityProfile`
- **Ownership:** policy-to-intent mapping
- **Must not add:** risk or threshold logic

### VisibilityEngine

- **Inputs:** `VisibilityProfile`, `ClientState`
- **Outputs:** `VisibilityAction`
- **Ownership:** logical visibility planning
- **Must not add:** IP/MAC/OpenFlow resolution

### RemoraController

- **Inputs:** planned adaptive results and retained controller state
- **Outputs:** optional enforcement calls and debug records
- **Ownership:** live packet orchestration
- **Must not add:** feature extraction or policy selection

### OpenFlowVisibilityAdapter

- **Inputs:** `VisibilityAction` objects and runtime context
- **Outputs:** concrete OpenFlow-oriented enforcement plans
- **Ownership:** OpenFlow translation
- **Must not add:** scoring, policy selection, or runtime-state ownership

### FlowManager

- **Inputs:** concrete OpenFlow helper arguments
- **Outputs:** installed OpenFlow rules or packet-out messages
- **Ownership:** OpenFlow helper operations
- **Must not add:** adaptive scoring or policy logic

