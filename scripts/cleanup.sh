#!/usr/bin/env bash
set -euo pipefail

# Web recon now: clear the Mininet testbed between HTTP visibility runs.
# Future work starts here: keep the cleanup flow reusable for SSH, database,
# and admin experiment suites later on.
sudo mn -c
rm -f \
  data/observations/http_observations.jsonl \
  data/debug/adaptive_decisions.csv \
  data/debug/adaptive_timelines.json \
  data/calibration/passive_calibration.json \
  data/adaptive_smoke/adaptive_defense_smoke_*.json
