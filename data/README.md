# data

Contains generated outputs from ReMORA experiments.

Scope split for this folder:

- Web reconnaissance now: outputs from baseline, static visibility, adaptive
  workflow, progressive distortion, map reconstruction, and utility
  evaluation runs
- Future work starts here: SSH, database, and admin experiment outputs if the
  project later expands beyond the web surface

Typical content:
- raw controller logs
- scan logs and command output
- parsed metrics
- reconstructed attacker network maps
- baseline, restricted, and deceptive run artifacts
- common staging folders such as `baseline/`, `restricted/`, `deceptive/`,
  `logs/`, and `parsed/`

Do not place source code, controller modules, or documentation here.

Keep large generated files out of version control unless they are intentionally
curated for the research record.
