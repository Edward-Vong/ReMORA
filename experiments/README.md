# experiments

Reproducible validation and experiment scripts live here.

`static_visibility.py` supports both legacy and methodology validation modes
and writes outputs under `data/`.

The canonical validation helper module is
`experiments/static_visibility_validation.py`.
`static_visibility_validation.py` at the repository root is kept only as a
compatibility wrapper for older imports.

Generate the ground-truth input used by the experiment pipeline with:

```bash
python experiments/ground_truth.py --output data/maps/ground_truth.json
```

The file is derived from the config files, and its timestamp reflects the
generation time.
