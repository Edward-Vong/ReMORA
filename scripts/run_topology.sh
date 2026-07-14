#!/usr/bin/env bash
set -euo pipefail

# Web recon now: launch the Mininet testbed for the HTTP-focused summer
# prototype.
# Future work starts here: extend the topology with SSH, database, and admin
# service paths once the web scope is done.
if ! sudo python3 -c "import mininet" >/dev/null 2>&1; then
  echo "ERROR: Mininet is not installed in the Python environment used by sudo python3." >&2
  echo "" >&2
  echo "ReMORA Milestone 1 needs Mininet and Open vSwitch installed system-wide." >&2
  echo "On Ubuntu/SEED VM, try:" >&2
  echo "  sudo apt update && sudo apt install -y mininet openvswitch-switch" >&2
  echo "" >&2
  echo "If package installation is not available, use a Mininet VM instead." >&2
  exit 1
fi

sudo python3 topology/basic_topology.py
