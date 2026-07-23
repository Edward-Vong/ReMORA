# Adaptive Pipeline

This document describes the passive/adaptive decision pipeline and the
ownership boundary for each stage.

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
- **State owned:** observation record only
- **State not owned:** client history, risk, policy, or enforcement

### FeatureExtractor

- **Inputs:** `ReconObservation`, `ClientState`
- **Outputs:** `NormalizedFeatureSet`
- **Ownership:** observation interpretation
- **Must not add:** risk scoring or enforcement
- **State owned:** per-client feature interpretation history if needed
- **State not owned:** risk scores, policy, or OpenFlow details

### RiskEngine

- **Inputs:** `NormalizedFeatureSet`, `ClientState`
- **Outputs:** `RiskDecision`
- **Ownership:** risk scoring
- **Must not add:** HTTP parsing or OpenFlow logic
- **State owned:** risk calculation only
- **State not owned:** HTTP transport or controller state

### PolicyEngine

- **Inputs:** `RiskDecision`, `ClientState`
- **Outputs:** `PolicyDecision`
- **Ownership:** thresholding and policy transitions
- **Must not add:** feature extraction or enforcement
- **State owned:** policy selection outcome
- **State not owned:** feature history or enforcement

### PolicyResolver

- **Inputs:** `PolicyDecision`
- **Outputs:** `VisibilityProfile`
- **Ownership:** policy-to-intent mapping
- **Must not add:** risk or threshold logic
- **State owned:** abstract visibility profile
- **State not owned:** risk thresholds or enforcement

### VisibilityEngine

- **Inputs:** `VisibilityProfile`, `ClientState`
- **Outputs:** `VisibilityAction`
- **Ownership:** logical visibility planning
- **Must not add:** IP/MAC/OpenFlow resolution
- **State owned:** abstract visibility actions
- **State not owned:** service endpoint resolution or OpenFlow rules

### Passive recovery

- **Inputs:** `ClientState`, current timestamp, qualifying reconnaissance
  timestamps
- **Outputs:** gradual risk decay and at-most-one-level visibility recovery
- **Ownership:** runtime bookkeeping
- **Must not add:** feature extraction, policy thresholds, or enforcement
- **State owned:** current client risk and policy state
- **State not owned:** feature extraction history or OpenFlow control

### RemoraController

- **Inputs:** planned adaptive results and retained controller state
- **Outputs:** optional enforcement calls and debug records
- **Ownership:** live packet orchestration
- **Must not add:** feature extraction, policy selection, or clean-window
  policy logic
- **State owned:** live packet context, datapath handles, enforcement choice
- **State not owned:** feature interpretation or policy thresholding

### OpenFlowVisibilityAdapter

- **Inputs:** `VisibilityAction` objects and runtime context
- **Outputs:** concrete OpenFlow-oriented enforcement plans
- **Ownership:** OpenFlow translation
- **Must not add:** scoring, policy selection, or runtime-state ownership
- **State owned:** adapter-side enforcement plan/result
- **State not owned:** scoring, policy, or client history

### FlowManager

- **Inputs:** concrete OpenFlow helper arguments
- **Outputs:** installed OpenFlow rules or packet-out messages
- **Ownership:** OpenFlow helper operations
- **Must not add:** adaptive scoring or policy logic
- **State owned:** concrete OpenFlow helper outputs
- **State not owned:** adaptive observation, scoring, or policy selection
