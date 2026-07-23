# Development

## Environment Setup

Use the repository Python environment or create one with:

```bash
python -m venv .venv
```

Run commands from the repository root so the project import paths stay
consistent for both pytest and the controller entry point.

## Core Commands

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

For a detailed human-run validation checklist, see
`docs/manual-validation.md`.

## Controller Startup

The controller reads `config/adaptive_visibility.yaml` on startup. The current
mode contract is:

- `static_baseline` - legacy static enforcement only
- `adaptive_passive` - adaptive observation, scoring, calibration, and
  timelines, with legacy enforcement preserved
- `adaptive_enforcing` - adaptive pipeline plus optional OpenFlow enforcement

If `adaptive_visibility.mode` is missing, the legacy
`adaptive_visibility.enabled` key remains the compatibility fallback.

At startup, the controller logs a compact `REMORA_MODE ...` line that records
the selected runtime mode and the source of that selection.

Configuration profiles for adaptive feature windows and recovery live under
`config/adaptive_profiles.yaml` and `config/risk_decay.yaml`. The `test`
profile preserves current characterization behavior, while the `methodology`
profile carries the research-facing starting values.

Passive recovery uses the most recent qualifying reconnaissance timestamp as
its clean-window reference. Benign traffic that never qualified as
reconnaissance does not start decay or recovery on its own.

## Packet Path

PacketIn processing remains the legacy enforcement baseline:

```text
PacketIn -> TrustManager -> VisibilityManager -> ServiceManager -> FlowManager
```

When adaptive visibility is enabled, PacketIn handling also performs a
passive audit and records adaptive observability artifacts.

## HTTP Observation Path

Instrumented HTTP services write JSONL observations under
`data/observations/http_observations.jsonl`.

The controller periodically ingests those records, converts them into
`ReconObservation` objects, and runs the adaptive pipeline:

```text
HTTP Observation -> FeatureExtractor -> RiskEngine -> PolicyEngine
  -> PolicyResolver -> VisibilityEngine
```

In passive mode, the result is recorded for calibration and timeline analysis
only. In enforcing mode, the controller may route the resulting abstract
actions through `OpenFlowVisibilityAdapter`.

Debug artifacts and calibration artifacts are generated automatically during
adaptive runs:

- `data/calibration/passive_calibration.json`
- `data/debug/adaptive_decisions.csv`
- `data/debug/adaptive_timelines.json`

## Calibration and Debug Exports

Adaptive runs produce:

- `data/calibration/passive_calibration.json`
- `data/debug/adaptive_decisions.csv`
- `data/debug/adaptive_timelines.json`

These files are generated artifacts and should not be edited by hand.

## Smoke Validation

`experiments/adaptive_defense_smoke.py` is the main end-to-end validation
script for the adaptive HTTP path. It exercises the fixed defender request
sequence and summarizes the resulting calibration, debug, and enforcement
artifacts.

Passive mode should report adaptive decisions without changing enforcement.
Adaptive enforcing mode should only diverge from the legacy path when the
adapter reports that real enforcement was applied.

When extending the adaptive HTTP path:

- add new observations in `services/` or the observation ingestion layer
- add new feature logic in `src/features/`
- add new scoring behavior in `src/risk/`
- add new policy transitions in `src/policy/`
- add new logical visibility actions in `src/visibility/`

## Common Debugging Workflow

1. Check the controller startup `REMORA_MODE` line.
2. Inspect `data/observations/http_observations.jsonl`.
3. Inspect `data/debug/adaptive_decisions.csv`.
4. Inspect `data/debug/adaptive_timelines.json`.
5. Inspect `data/calibration/passive_calibration.json`.
6. Re-run the relevant pytest module.

## Extension Points

Add new behavior in the module that owns the responsibility:

- new observations -> `features/`
- new scoring rules -> `risk/`
- new policy transitions -> `policy/`
- new logical visibility intents -> `visibility/`
- new OpenFlow translation behavior -> `visibility/openflow_visibility_adapter.py`
- new packet orchestration -> `src/controller.py`

## Troubleshooting

- If pytest leaves stale temporary directories, clear `.pytest_tmp/`.
- If the controller starts in the wrong mode, check
  `config/adaptive_visibility.yaml`.
- If the smoke tests report empty calibration data, confirm the HTTP
  observation file exists and is being ingested.
- If adaptive enforcing falls back to legacy enforcement, inspect the
  adapter logs and the controller traceback for the missing state.
