#!/usr/bin/env bash
set -euo pipefail

# Web recon now: clear the Mininet testbed between HTTP visibility runs.
# Future work starts here: keep the cleanup flow reusable for SSH, database,
# and admin experiment suites later on.
sudo mn -c
