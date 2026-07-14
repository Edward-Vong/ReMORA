# services

Contains assets for real, decoy, and canary services used by ReMORA.

Scope split for this folder:

- Web reconnaissance now: real, decoy, and canary assets for the current HTTP
  surface
- Future work starts here: SSH, database, and admin service assets when the
  service surface expands

Examples:
- service content for real hosts
- decoy service content
- canary or honey service assets

Do not place controller code, topology code, or experiment scripts here.

This folder supports service-side behavior that the flow manager and controller
will eventually steer clients toward or away from.
