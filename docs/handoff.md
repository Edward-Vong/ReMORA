# Handoff

This document is written for a new developer joining ReMORA.

## Current Architecture

- `TrustManager` and `VisibilityManager` are legacy/static compatibility
  layers.
- `RiskEngine` and `PolicyEngine` own the adaptive decision model.
- `VisibilityEngine` turns policy decisions into abstract visibility intent.
- `OpenFlowVisibilityAdapter` translates abstract actions into concrete
  enforcement calls.
- `RuntimeContext` owns mutable per-client runtime state, calibration, and
  timelines.
- passive recovery uses qualifying reconnaissance timestamps, so benign
  traffic alone should not unlock decay or visibility recovery
- `RemoraController` owns packet handling and live enforcement.

## Important Decisions

- Static visibility remains the default baseline.
- Adaptive passive mode is for observation and comparison only.
- Adaptive enforcing is optional and must be enabled explicitly.
- HTTP payload parsing stays out of the controller.
- `ClientState` stores only current runtime state.

## Where to Continue Development

- add new observation logic in `features/`
- add new scoring behavior in `risk/`
- add new policy transitions in `policy/`
- add new visibility intent in `visibility/`
- add new runtime bookkeeping in `runtime/`

## Where Not to Modify Code

- avoid changing `controller.py` unless you are working on orchestration
- avoid changing `flow_manager.py` unless you are touching OpenFlow helpers
- avoid changing `TrustManager` or `VisibilityManager` semantics
- avoid changing experiments unless you are updating validation scripts

## Safe Extension Points

- new feature extractors
- new policy mappings
- new visibility actions
- additional export fields
- new validation scripts

## Dangerous Areas

- OpenFlow enforcement
- runtime mode selection
- static compatibility aliases
- packet context retention
- generated artifact formats

## Testing Expectations

- run `python -m pytest`
- keep the adaptive smoke scripts working
- preserve the legacy static baseline behavior
- avoid adding hidden state to `ClientState`
- keep clean-window logic tied to qualifying reconnaissance rather than any
  arbitrary observation timestamp
