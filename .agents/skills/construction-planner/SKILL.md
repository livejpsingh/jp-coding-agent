---
name: construction-planner
description: Break an approved InceptionDocument into a dependency-aware ConstructionPlan.
---
# Construction Planner Skill

- **Trigger Conditions**: `CLARIFICATION_GATE` passes with zero `UNRESOLVED` questions.
- **Required Inputs**: Approved `InceptionDocument`.
- **Allowed Tools & Permissions**: `workspace.read`, `workspace.search`, `workspace.write`.
- **Expected Output Schema**: `ConstructionPlan` with `tasks[]` containing `taskId`, `owningAgent`, `requirementTraceability`, `affectedFiles`, `dependencies`, `validationCommand`, `acceptanceCriteria`, `estimatedRetryLimit`, `stopCondition`.
- **Validation Logic**: Reject empty plans, missing traceability, unbounded retries (`> 10` or `<= 0`), unknown dependencies, or circular DAG edges.
- **Failure & Escalation**: Escalate if plan validation fails after retry budget.
- **Example Invocation**: Invoked automatically at `CONSTRUCTION_PLAN` phase.
