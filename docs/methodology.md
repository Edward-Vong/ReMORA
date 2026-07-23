# Methodology

## Research question

Can progressive client-specific visibility distortion reduce the operational
utility of attacker-generated web reconnaissance maps during adaptive
reconnaissance?

## Experimental conditions

1. Baseline: every client sees the same web surface.
2. Static visibility: clients receive policy-based views through the legacy
   static path.
3. Methodology-aligned static visibility: the same static baseline is exposed
   through research-facing profile names.
4. Passive adaptive mode: the controller computes adaptive scores, plans, and
   calibration data without changing enforcement by default.
5. Future adaptive enforcement: reserved for later phases once the feature
   flag is intentionally enabled and validated.

## Risk model

Adaptive scoring consumes normalized feature values, combines feature-specific
weights into behavior and temporal scores, and then applies outer group
weights. Recovery and decay remain passive bookkeeping unless adaptive
enforcement is explicitly enabled. The clean-window clock is based on the
most recent qualifying reconnaissance observation, not arbitrary benign HTTP
traffic.

The methodology thresholds and normalization windows currently checked into
the repository are initial implementation values. They are intentionally
stable for characterization, but they have not yet been treated as final
experimentally calibrated constants.

## Visibility policy model

Visibility policy levels are:

- `normal`
- `low_risk`
- `restricted`
- `high_risk`
- `deceptive`

Static compatibility labels such as `trusted`, `unknown`, and `suspicious`
remain supported as aliases for the legacy baseline.

## Validation modes

`experiments/static_visibility.py` supports:

- `--mode legacy`
- `--mode methodology`

Legacy validation exercises the compatibility labels used by the original
static baseline.

Methodology validation exercises the research-facing labels:

- `normal`
- `low_risk`
- `restricted`
- `high_risk`
- `deceptive`

## Evidence sources

- controller logs
- calibration summaries
- client timelines
- HTTP observation JSONL records
- experiment output under `data/`

## Metrics

Primary metrics focus on reconnaissance utility:

- web map accuracy
- web surface completeness
- attacker confidence
- map reuse
- map transferability

Supporting signals include:

- probe waste
- decoy engagement
- time to useful map
- legitimate-user success
- controller overhead

## Notes

Static compatibility aliases are useful for comparison and transition work,
but they do not replace the methodology behind the adaptive scoring pipeline.
