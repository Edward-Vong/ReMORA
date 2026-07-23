# Controller

`src/controller.py` is the live orchestration layer for the prototype.

## Responsibilities

- accept PacketIn events from Ryu
- maintain the learning-switch fallback behavior
- invoke the legacy static visibility managers
- run the passive adaptive audit path when enabled
- ingest HTTP observations from instrumented services
- hand off completed adaptive HTTP decisions to the OpenFlow adapter when
  adaptive enforcing is selected
- emit calibration and observability records
- keep passive adaptive recovery separate from packet forwarding

## PacketIn Processing

The controller still starts with the legacy path:

```text
PacketIn -> TrustManager -> VisibilityManager -> ServiceManager -> FlowManager
```

When adaptive visibility is enabled, the controller also performs passive
observation, scoring, policy selection, visibility planning, and passive
recovery bookkeeping.

## HTTP Ingestion

Instrumented services write HTTP-layer observations to
`data/observations/http_observations.jsonl`. The controller periodically reads
that file, converts records into `ReconObservation` objects, and feeds them
into the runtime pipeline.

## HTTP Adaptive Handoff

The controller owns the OpenFlow adapter boundary. RuntimeContext computes the
adaptive decision, but the controller resolves the live datapath and applies
enforcement when adaptive enforcing is selected.

If the adapter does not apply real enforcement, the controller keeps the
legacy static path active.

The active runtime mode is selected explicitly from
`config/adaptive_visibility.yaml`. `adaptive_passive` always records the
adaptive result without changing enforcement, while `adaptive_enforcing`
invokes the adapter only when real enforcement is applied.

## Runtime Modes

- `static_baseline`
- `adaptive_passive`
- `adaptive_enforcing`

The mode is selected from `config/adaptive_visibility.yaml`.

## Datapath Ownership

The controller owns the live datapath, packet context, and retained packet
state needed for enforcement. RuntimeContext does not own OpenFlow objects.

## Why RuntimeContext Does Not Perform OpenFlow

RuntimeContext is transport-agnostic. It owns runtime state, calibration, and
timelines, but it does not depend on Ryu or OpenFlow. That keeps it reusable
for tests, exports, and passive analysis.
