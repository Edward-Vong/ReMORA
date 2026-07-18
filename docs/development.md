# Development

## Environment setup

Use the repository Python environment or create one with `python -m venv
.venv` if needed. Keep project-specific packages installed in the active
environment used for tests and experiments.

## Common commands

Run the test suite:

```bash
python -m pytest
```

Run the controller:

```bash
./scripts/run_controller.sh
```

Run the Mininet topology:

```bash
./scripts/run_topology.sh
```

Run static visibility validation:

```bash
python experiments/static_visibility.py --mode legacy
python experiments/static_visibility.py --mode methodology
```

Generate the ground-truth map used by the experiment pipeline:

```bash
python experiments/ground_truth.py --output data/maps/ground_truth.json
```

`data/maps/ground_truth.json` is generated from the current config files, and
its `generated_at` field records when the file was produced.

## Feature flags

Adaptive visibility is controlled through configuration and defaults to off.
When `adaptive_visibility.enabled` is false or missing, the controller keeps
using the legacy static path.

## Generated outputs

Generated files live under `data/` and are ignored by git. Common locations
include:

- `data/observations/`
- `data/calibration/`
- `data/debug/`
- `data/runs/`
- `data/raw/`
- `data/maps/`
- `data/static_visibility/`

Static visibility validation and experiment helpers may regenerate files under
those locations as needed.

## Troubleshooting

- If `pytest` leaves stale temporary directories, remove `.pytest_tmp/`.
- If static visibility validation complains about missing ground truth, run
  `python experiments/ground_truth.py --output data/maps/ground_truth.json`
  first.
- If Mininet or the controller fails to start, confirm the legacy static path
  is still the default and that feature flags are not enabling adaptive
  enforcement.

## Reading order for contributors

1. `docs/codex-context.md`
2. `docs/architecture.md`
3. `docs/development.md`
4. `docs/methodology.md`
