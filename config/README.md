# config

Contains the YAML source of truth for ReMORA.

Scope split for this folder:

- Web reconnaissance now: topology, services, trust levels, and visibility
  policies for the current HTTP-focused implementation
- Future work starts here: YAML entries for SSH, database, and admin service
  definitions when those extensions become active

Files here define:
- topology layout and host addressing
- service instances and roles
- trust-level thresholds
- visibility policies
- adaptive risk weights and group weights
- adaptive policy thresholds
- adaptive visibility action mappings

Do not place controller code, experiment results, or generated logs here.

The `src/` modules load these files and use them to prepare future visibility
decisions without hardcoding policy into the controller.
