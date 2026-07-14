#!/usr/bin/env bash
set -euo pipefail

# Web recon now: start the Ryu controller that enforces the current HTTP
# visibility policies.
# Future work starts here: add SSH, database, and admin policy wiring only
# after the web surface work is complete.
ryu-manager src/controller.py
