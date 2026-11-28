---
name: frontend-integrator
description: Connect approved API contracts to UI components, state, accessibility, and E2E tests.
---
# Frontend Integrator Skill

- **Trigger Conditions**: `FRONTEND_IMPLEMENTATION` phase with `frontend-integrator` tasks.
- **Required Inputs**: `ConstructionTask[]`, `InceptionDocument`.
- **Allowed Tools & Permissions**: `workspace.read`, `workspace.search`, `workspace.write`, `build.run`, `test.run`, `playwright.run`, `lighthouse.run`.
- **Expected Output Schema**: `ImplementationOutput` (`files[]`, `notes`).
- **Validation Logic**: Must verify loading/empty/error states, Playwright E2E, and Lighthouse JSON thresholds (>= 90 Performance & Accessibility).
- **Failure & Escalation**: Escalate if retries exhausted or Lighthouse/Playwright fails repeatedly.
- **Example Invocation**: Invoked automatically at `FRONTEND_IMPLEMENTATION` phase.
