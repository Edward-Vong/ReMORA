# experiments

Reproducible validation and experiment scripts live here.

`static_visibility.py` supports both legacy and methodology validation modes
and writes outputs under `data/`.

Generate the ground-truth input used by the experiment pipeline with:

```bash
python experiments/ground_truth.py --output data/maps/ground_truth.json
```

The file is derived from the config files, and its timestamp reflects the
generation time.
