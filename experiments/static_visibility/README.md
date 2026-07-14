# experiments/static_visibility

Contains static client-specific visibility experiment staging artifacts.

Scope split for this folder:

- Web reconnaissance now: trusted, unknown, and suspicious web-view
  validation artifacts
- Future work starts here: SSH, database, and admin visibility experiments if
  those services are expanded later

Use this folder for:
- logs from trusted, unknown, and suspicious client runs
- static visibility scan outputs
- reconstructed attacker network map outputs under static policies
- notes or artifacts from repeated validation runs

Do not place controller code or topology definitions here.

This folder supports the phase where clients receive different observable
service views without changing the physical network.

The validation runner in `experiments/static_visibility.py` cleans up Mininet
before and after each run, so repeated checks do not require manual `mn -c`.
