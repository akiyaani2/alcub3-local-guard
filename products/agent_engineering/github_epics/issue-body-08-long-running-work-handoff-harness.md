## EPIC: Long-Running Work Handoff Harness

Make multi-session agent work resumable through artifacts, not hidden chat context.

### Goal

Create initializer/resumer handoff packets for long-running research-to-prototype workflows. A task should resume from manifests, source packets, outputs, and review state after context reset.

### Owners

- Runtime doctrine: Architecture Lead
- Implementation: Harness Engineering Lead
- State/health: Runtime Health Lead
- Routing: Routing Lead

### Proposed Paths

- `products/agent_engineering/handoff/`
- `products/agent_engineering/fixtures/handoffs/`
- `tests/test_agent_engineering_handoff.py`

### Phases

1. Define handoff packet fields.
2. Add initializer output for a Physical AI opportunity task.
3. Add resumer validation that refuses stale/missing source packets.
4. Add failure-class preservation across sessions.

### Acceptance Criteria

- A task can be stopped and resumed from files alone.
- Handoff packet includes current step, blockers, outputs, accepted claims, rejected claims, and next acceptance criteria.
- Stale or missing source packets block resumption.

### Red Lines

No hidden chat-only state as proof. No automatic continuation into external actions.
