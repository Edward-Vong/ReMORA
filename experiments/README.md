# experiments

Reproducible validation and experiment scripts live here.

## Current experiment paths

- `static_visibility.py` validates the legacy static baseline and the
  methodology-aligned static profiles.
- `adaptive_defense_smoke.py` runs the fixed defender-side HTTP smoke test.
- `run_v2_pilot.py` runs a representative 12-trial readiness pilot.
- `run_v2_campaign.py` runs or resumes the corrected 288-trial campaign.
- `audit_v2_campaign.py` validates collected evidence without modifying it.
- `compile_v2_research_package.py` produces the analysis-ready evidence bundle.
- `static_visibility_validation.py` is the canonical static-validation helper.
- `trial_runtime.py` contains shared HTTP request and observation helpers for
  live trials.

The superseded 90-trial campaign and pre-campaign standalone probe pipeline
were removed. The `v2` suffix identifies the corrected, frozen research
protocol used for the latest campaign; it is not a parallel implementation.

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

## Corrected campaign

Run a quick representative pilot with:

```bash
sudo python3 experiments/run_v2_pilot.py
```

Run or resume the full campaign with:

```bash
sudo python3 experiments/run_v2_campaign.py
sudo python3 experiments/run_v2_campaign.py --resume
```

Each trial records its scenario ground truth and scanner-visible round maps in
the trial directory. Generated outputs remain local under `data/`.
