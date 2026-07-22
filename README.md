# ReMORA

ReMORA is a research prototype for client-specific visibility distortion on a
web-focused SDN testbed.

It studies how different clients can be shown different network surfaces while
the underlying infrastructure stays stable.

## Architecture

```text
Legacy static baseline

PacketIn
  -> TrustManager
  -> VisibilityManager
  -> ServiceManager
  -> FlowManager

Adaptive pipeline

HTTP Observation
  -> FeatureExtractor
  -> RiskEngine
  -> PolicyEngine
  -> VisibilityEngine
  -> RemoraController
  -> OpenFlowVisibilityAdapter
  -> FlowManager
```

The legacy static path remains the default baseline. The adaptive pipeline can
run in passive audit mode or, when explicitly enabled, in adaptive enforcing
mode.

## Repository Layout

```text
config/        YAML configuration for trust, visibility, services, and mode selection
data/          Generated observations, calibration outputs, debug artifacts, and reports
docs/          Developer, architecture, methodology, and handoff documentation
experiments/   Reproducible validation and smoke-test scripts
scripts/       Helpers for starting, stopping, and cleaning up the prototype
services/      Instrumented HTTP services and service assets
src/           Controller, runtime pipeline, managers, adapters, and shared models
tests/         Pytest suite covering the current implementation
topology/      Mininet topology definitions
```

## Current Capabilities

- legacy static visibility enforcement
- methodology-aligned static profile names
- passive adaptive observation, scoring, planning, calibration, and timelines
- optional adaptive enforcing mode behind configuration
- HTTP-layer observation ingestion from instrumented services
- calibration and debug exports
- smoke validation for legacy and adaptive modes

## Current Status

ReMORA currently ships with:

- `static_baseline` as the checked-in default runtime mode
- `adaptive_passive` for passive scoring and comparison
- `adaptive_enforcing` for optional enforcement through the adapter

TrustManager and VisibilityManager remain legacy compatibility components.
Adaptive scoring belongs to RiskEngine and PolicyEngine.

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

## Known Limitations

- Adaptive enforcement is still controlled by configuration and remains an
  explicit opt-in path.
- The controller is orchestration-only; it does not parse HTTP payloads.
- The current implementation is scoped to the web-focused testbed.

## Future Direction

The next work items are protocol expansion, richer evidence extraction,
additional experimental validation, and performance tuning.
