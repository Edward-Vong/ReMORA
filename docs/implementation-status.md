# Implementation Status

This document summarizes the current adaptive HTTP pipeline implementation.

## Implemented

- instrumented HTTP observations
- observation ingestion into `ReconObservation`
- behavior and temporal feature extraction
- risk scoring
- passive risk decay
- passive visibility recovery
- policy selection
- policy-to-visibility resolution
- logical visibility planning
- passive adaptive calibration
- client timelines
- optional adaptive enforcing mode
- OpenFlow translation at the adapter boundary

## Validated

- Python test suite
- characterization tests for the current methodology-aligned behavior
- passive adaptive smoke flow
- adaptive enforcing smoke flow
- calibration export
- debug CSV export
- timeline export

## Python-Tested

- yes

## Mininet-Tested

- documented separately in `docs/manual-validation.md`
- not rerun as part of this documentation pass

## Future Work

- protocol expansion beyond HTTP
- richer live deployment validation
- methodological calibration against captured experiment results
- additional performance tuning

## Calibration Needed

- the methodology-aligned feature semantics may still need empirical tuning in
  later experiments
- the default test profile intentionally preserves the current characterization
  behavior for regression safety

## Known Limitations

- adaptive enforcing remains opt-in
- legacy static visibility remains the default baseline
- HTTP parsing stays out of the controller
- OpenFlow-specific logic remains isolated at the adapter boundary
