# docs

Contains project documentation for ReMORA.

Use this folder for:
- project brief and research framing
- architecture notes
- methodology notes
- roadmap and milestones
- developer context such as `codex-context.md`

See `architecture.md` for the current system overview and component
responsibilities.

See `architecture-invariants.md` for the refactoring boundaries and
architecture invariants that future changes must preserve.

Do not place source code, experiment outputs, or runtime logs here.

These documents explain how the codebase supports client-specific visibility
distortion, adaptive reconnaissance workflows, and reconnaissance utility
evaluation.

Scope split used throughout this folder:

- Web reconnaissance now: the current summer implementation focus in the
  controller, topology, experiments, and milestone docs
- Future work starts here: SSH, database, and admin extensions once the web
  scope is complete
