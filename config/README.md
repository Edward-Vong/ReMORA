# config

Contains the YAML source of truth for ReMORA.

Files here define:
- topology layout and host addressing
- service instances and roles
- trust-level thresholds
- visibility policies

Do not place controller code, experiment results, or generated logs here.

The `src/` modules load these files and use them to prepare future visibility
decisions without hardcoding policy into the controller.

