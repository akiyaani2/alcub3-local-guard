## EPIC: Active Readiness Audit for Agent Fleets

Prevent configured-but-not-active agent sprawl.

### Goal

Track every builder agent and provider adapter as configured, pre-release, active, blocked, deprecated, or archived based on manifest, benchmarks, usage, error rate, proof output, and DRI.

### Owners

- Lifecycle: Agent Lifecycle Lead
- Runtime health: Runtime Health Lead
- Governance: Governance & Standards Lead
- Routing: Routing Lead

### Proposed Paths

- `products/agent_engineering/readiness/`
- `products/agent_engineering/readiness.py`
- `tests/test_agent_engineering_readiness_audit.py`

### Phases

1. Define active-readiness record schema.
2. Seed records for provider adapters and Physical AI harness.
3. Add audit script.
4. Add stale/configured-ghost detection.

### Acceptance Criteria

- No active status without DRI, manifest, benchmark, source packet, allowed providers, proof output, and exit criteria.
- Configured-but-unused records are flagged.
- Audit output is machine-readable and owner-readable.

### Red Lines

Do not create new agents to solve narrow single-function tasks. Prefer skills, scripts, templates, or provider adapters.
