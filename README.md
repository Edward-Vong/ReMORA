# ReMORA

ReMORA is a research prototype for client-specific visibility distortion in a
web-focused software-defined networking testbed.

It lets different clients see different network surfaces while the underlying
topology remains stable. The project compares a legacy static baseline against
an adaptive HTTP pipeline that scores reconnaissance behavior, plans abstract
visibility actions, and optionally enforces them through OpenFlow.

## Architecture

```text
Legacy static baseline
PacketIn -> TrustManager -> VisibilityManager -> ServiceManager -> FlowManager

Adaptive HTTP pipeline
HTTP Observation -> ReconObservation -> FeatureExtractor -> RiskEngine
  -> RiskDecayEngine -> PolicyEngine -> PolicyResolver -> VisibilityEngine
  -> RemoraController -> OpenFlowVisibilityAdapter -> FlowManager
```

The legacy path remains the checked-in default. The adaptive pipeline can run
in passive audit mode or, when explicitly enabled, in adaptive enforcing mode.

## Repository Structure

```text
config/        YAML configuration for trust, visibility, adaptive profiles, and runtime mode selection
data/          Generated observations, calibration outputs, debug artifacts, and reports
docs/          Architecture, methodology, development, validation, and handoff documentation
experiments/   Reproducible validation, smoke-test, and research-campaign scripts
scripts/       Helpers for starting, stopping, and cleaning up the prototype
services/      Instrumented HTTP services and service assets
src/           Controller, runtime pipeline, managers, adapters, and shared models
  core/        Shared dataclasses, interfaces, and client-state helpers
  features/    HTTP observation-to-feature extraction
  policy/      Policy selection and visibility-resolution helpers
  risk/        Risk scoring and passive decay/recovery
  runtime/     Runtime context, calibration, debug, and adaptive config
  visibility/  Logical visibility planning and OpenFlow translation
tests/         Pytest suite covering the current implementation
topology/      Mininet topology definitions
```

## Current Capabilities

- legacy static visibility enforcement
- methodology-aligned static profile names
- timestamped rolling behavior windows
- inferred reconnaissance rounds
- behavior and temporal feature extraction
- multiplicative passive risk decay and visibility recovery
- passive adaptive observation, scoring, planning, calibration, and timelines
- optional adaptive enforcing mode behind configuration
- HTTP-layer observation ingestion from instrumented services
- calibration, debug, and timeline exports
- smoke validation for legacy and adaptive modes
- corrected multi-resource research campaign and paper-data packaging

## Current Implementation Status

ReMORA currently ships with:

- `static_baseline` as the checked-in default runtime mode
- `adaptive_passive` for passive scoring and comparison
- `adaptive_enforcing` for optional enforcement through the adapter

TrustManager and VisibilityManager remain legacy compatibility components.
Adaptive scoring belongs to RiskEngine and PolicyEngine.
Adaptive visibility planning belongs to VisibilityEngine.
OpenFlow translation belongs to OpenFlowVisibilityAdapter.

## Quick Start

Run the tests:

```bash
python -m pytest
```

Start the controller:

```bash
./scripts/run_controller.sh
```

Start the Mininet topology:

```bash
./scripts/run_topology.sh
```

Run static visibility validation:

```bash
python experiments/static_visibility.py --mode legacy
python experiments/static_visibility.py --mode methodology
```

Run the adaptive defender smoke test:

```bash
sudo python3 experiments/adaptive_defense_smoke.py --mode adaptive_passive
sudo python3 experiments/adaptive_defense_smoke.py --mode adaptive_enforcing
```

Run the representative 12-trial research pilot:

```bash
sudo python3 experiments/run_v2_pilot.py
```

Run or resume the complete 288-trial campaign:

```bash
sudo python3 experiments/run_v2_campaign.py
sudo python3 experiments/run_v2_campaign.py --resume
```

The v2 protocol explicitly pins its adaptive parameter profile so campaign
reruns do not inherit a changing repository default.

## Runtime Modes

The controller reads `config/adaptive_visibility.yaml`.

- `static_baseline` keeps the legacy `TrustManager -> VisibilityManager ->
  FlowManager` path only.
- `adaptive_passive` runs the adaptive pipeline and still enforces through the
  legacy static path.
- `adaptive_enforcing` runs the adaptive pipeline and may invoke the OpenFlow
  adapter when concrete enforcement is available.

The legacy `adaptive_visibility.enabled` key remains a compatibility fallback
when `mode` is absent.

## Validation Status

The current implementation has been validated with:

- the Python test suite
- adaptive passive smoke validation
- adaptive enforcing smoke validation
- calibration export
- debug CSV export
- timeline export

## Generated Artifacts

Generated files live under `data/` and are ignored by git. Common outputs
include:

- `data/observations/http_observations.jsonl`
- `data/calibration/passive_calibration.json`
- `data/debug/adaptive_decisions.csv`
- `data/debug/adaptive_timelines.json`
- `data/static_visibility/`
- `data/adaptive_smoke/`

## Documentation Entry Points

Start here:

1. `docs/codex-context.md`
2. `docs/architecture.md`
3. `docs/methodology.md`
4. `docs/development.md`
5. `docs/research-methodology-v2.md`

## Current Limitations

- Adaptive enforcement is still controlled by configuration and remains an
  explicit opt-in path.
- The controller is orchestration-only; it does not parse HTTP payloads.
- The current implementation is scoped to the web-focused testbed.

## Future Work

The next work items are protocol expansion, richer evidence extraction,
additional experimental validation, and performance tuning.
