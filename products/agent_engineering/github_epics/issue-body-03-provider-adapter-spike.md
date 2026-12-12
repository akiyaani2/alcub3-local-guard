## EPIC: Provider Adapter Spike - Codex + Claude Agent SDK + Local

Create a provider-adapter interface so the control plane stays decoupled while execution providers remain swappable.

### Goal

Run the same `TaskDescriptor` through at least two provider adapters and one deterministic script adapter, then compare `ResultManifest` output.

### Owners

- Implementation: Harness Engineering Lead
- Runtime health: Runtime Health Lead
- Evaluation metrics: Evaluation & Provenance Lead

### Proposed Paths

- `products/agent_engineering/providers/`
- `products/agent_engineering/fixtures/tasks/`
- `tests/test_agent_engineering_provider_adapters.py`

### Phases

1. Define `execute(task_descriptor) -> result_manifest`.
2. Add deterministic script adapter.
3. Add local/Ollama review adapter stub with no credential access.
4. Add Codex local review adapter stub.
5. Add Claude Agent SDK design stub, blocked until approved credentials and package path exist.

### Acceptance Criteria

- All adapters return the same required manifest fields.
- Unsupported providers fail closed.
- Provider output includes provider ID, trace ID, task digest, source packet digest, and failure class.

### Red Lines

No raw secrets in prompts, no live SDK calls until credential scope and approval gates exist, no uncontrolled network access.
