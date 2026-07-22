# src

Python source for the controller, runtime pipeline, legacy compatibility
managers, flow helpers, adapters, and shared utilities.

## Major Areas

- `controller.py` - live Ryu controller and orchestration glue
- `core/` - shared data models, interfaces, and client state management
- `features/` - observation-to-feature extractors
- `risk/` - risk scoring and passive recovery
- `policy/` - policy selection and policy-to-visibility resolution
- `runtime/` - calibration, debug, enforcement-plan, and runtime-state helpers
- `visibility/` - abstract visibility planning and OpenFlow translation
- `service_manager.py` - concrete service lookup
- `trust_manager.py` - legacy static compatibility labels
- `visibility_manager.py` - static visibility compatibility profiles
- `flow_manager.py` - OpenFlow helper operations
- `utils/` - shared utility helpers

## Reading Tip

For the architecture boundaries, start with `docs/architecture.md`. For
developer workflow, start with `docs/development.md`.

