# experiments

Reproducible validation and experiment scripts live here.

## Scripts

- `static_visibility.py` validates the legacy static baseline and the
  methodology-aligned static profiles.
- `adaptive_defense_smoke.py` runs the fixed defender-side HTTP smoke test.
- `ground_truth.py` builds the deterministic map input used by the experiment
  pipeline.
- `static_visibility_validation.py` is the canonical validation helper module.
- `static_visibility_validation.py` at the repository root is kept only as a
  compatibility wrapper for older imports.

## Validation Modes

`static_visibility.py` supports two modes:

- `legacy` - validates the original static compatibility labels
- `methodology` - validates the research-facing static profile names

The methodology mode still uses the legacy-compatible static baseline under
the hood; it only changes the profile names used for validation.

## Generated Outputs

Experiment outputs are written under `data/`, including:

- `data/static_visibility/`
- `data/adaptive_smoke/`
- `data/maps/ground_truth.json`

Generated artifacts should not be edited by hand.

## Ground Truth Map

Generate the ground-truth input used by the experiment pipeline with:

```bash
python experiments/ground_truth.py --output data/maps/ground_truth.json
```

The file is deterministic for a given repository state and is derived from the
current config files.
