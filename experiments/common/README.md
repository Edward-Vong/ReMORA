# experiments/common

Contains shared helpers used by multiple ReMORA experiment scripts.

Scope split for this folder:

- Web reconnaissance now: shared helpers for the web workflow, metrics, and
  attacker web-map reconstruction
- Future work starts here: helpers for SSH, database, and admin experiments
  if those services are added later

Typical files here:
- scanner helpers
- reconnaissance utility metrics
- attacker network map reconstruction helpers

Do not place controller logic or Mininet topology definitions here.

This folder supports the experiment layer by keeping reusable analysis code
separate from individual baseline, static visibility, and progressive runs.
