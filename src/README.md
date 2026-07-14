# src

Contains the Python source for the ReMORA controller and policy helpers.

Scope split for this folder:

- Web reconnaissance now: controller, trust, visibility, service, and flow
  logic for the HTTP-focused summer prototype
- Future work starts here: SSH, database, and admin service handling once the
  web scope expands

Typical modules:
- `controller.py` for the Ryu entry point
- `trust_manager.py` for trust-level loading and future scoring hooks
- `visibility_manager.py` for visibility policy lookup
- `service_manager.py` for service resolution
- `flow_manager.py` for OpenFlow rule helpers
- `utils/` for shared helper functions

Do not place experiment outputs or Mininet topology files here.

Keep the controller lightweight and move policy concerns into the manager
modules.
