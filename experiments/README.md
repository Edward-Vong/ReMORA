# experiments

Contains reproducible experiment scripts, run notes, and analysis for ReMORA.

Scope split for this folder:

- Web reconnaissance now: baseline checks, static visibility runs, adaptive
  web workflow runs, progressive visibility runs, web-map reconstruction, and
  reconnaissance utility evaluation
- Future work starts here: SSH, database, and admin experiment suites that
  may be added after the web study is complete

Examples:
- baseline environment checks
- static client-specific visibility runs
- adaptive reconnaissance workflow runs
- progressive visibility distortion runs
- attacker network map reconstruction
- reconnaissance utility evaluation
- shared helpers in `common/`
- current staging folders such as `baseline/` and `static_visibility/`

Do not place controller code or topology definitions here.

Use this folder for experiment automation and summaries, while storing generated
outputs under `data/`.
