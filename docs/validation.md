# Validation

This page summarizes the completed validation state of the repository.

## What Works

- Static visibility remains the default baseline.
- Methodology-aligned static validation works alongside the legacy labels.
- Adaptive passive mode runs the observation, scoring, planning, calibration,
  and timeline pipeline.
- Adaptive enforcing mode can invoke the OpenFlow adapter when enabled.
- HTTP-layer observations are ingested from instrumented services.
- Calibration export, adaptive CSV export, and timeline export are working.
- Smoke validation covers the passive and enforcing adaptive flows.
- Passive recovery is based on qualifying reconnaissance timestamps rather
  than benign traffic that never qualified as reconnaissance.

## Final Smoke Summary

The current adaptive smoke validation reports:

- HTTP observations written and consumed
- calibration records written
- debug CSV records written
- timeline records written
- passive summaries for non-enforcing runs
- enforcement summaries for enforcing runs

Refer to the generated artifacts under `data/` for the current run outputs.

## Evidence Sources

- controller logs
- `data/observations/http_observations.jsonl`
- `data/calibration/passive_calibration.json`
- `data/debug/adaptive_decisions.csv`
- `data/debug/adaptive_timelines.json`
- `data/adaptive_smoke/`
