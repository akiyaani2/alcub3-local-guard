## EPIC: Hooks, Approvals, and Credential Scope

Build deterministic controls around provider execution.

### Goal

Provider adapters must preflight source packets, allowed providers, network policy, credential scope, and approval state before execution, then postflight proof outputs and failure classes.

### Owners

- Runtime health: Runtime Health Lead
- Agent lifecycle: Agent Lifecycle Lead
- Security/compliance review: Governance & Standards Lead

### Proposed Paths

- `products/agent_engineering/hooks/`
- `products/agent_engineering/credential_scope/`
- `tests/test_agent_engineering_hooks.py`

### Phases

1. Add preflight checks for source packet, benchmark, allowed provider, and network policy.
2. Add credential-scope object with owner, scope, TTL, and approval state.
3. Add postflight checks for result manifest, proof artifacts, and failure class.
4. Add blocked external-action test.

### Acceptance Criteria

- Missing source packet blocks execution.
- Network-enabled tasks are blocked at the current gate.
- Credential requests without scope and approval are blocked.
- Result without human review state is rejected.

### Red Lines

No raw secrets in prompts, no persistent provider credentials in arbitrary agent workspaces, no external action without explicit approval.
