#!/usr/bin/env bash
set -euo pipefail

# Web recon now: start the Ryu controller that enforces the current HTTP
# visibility policies.
# Future work starts here: add SSH, database, and admin policy wiring only
# after the web surface work is complete.
#
# Prefer the environment's native Ryu launcher (the normal path on an Ubuntu
# VM). The compatibility shim is only a fallback for newer Python/Eventlet
# combinations such as Ubuntu 24.04; it is not a runtime requirement.
RYU_COMMAND="${RYU_MANAGER_BIN:-ryu-manager}"
if command -v "$RYU_COMMAND" >/dev/null 2>&1; then
    exec "$RYU_COMMAND" src/controller.py "$@"
fi

PYTHON_COMMAND="${PYTHON_BIN:-python3}"
exec "$PYTHON_COMMAND" scripts/ryu_manager_compat.py src/controller.py "$@"
