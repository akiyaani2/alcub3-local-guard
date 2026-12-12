## EPIC: Universal Agent Task Protocol

Build the canonical task/result contract layer for ALCUB3 agent engineering.

### Goal

Define and validate `TaskDescriptor`, `SourcePacket`, `BenchmarkSuite`, `ResultManifest`, and `ReviewState` so every agent or provider adapter works from the same proof contract.

### Owners

- Doctrine: Architecture Lead
- Implementation: Harness Engineering Lead
- Standards: Governance & Standards Lead
- Routing: Routing Lead

### Current Seed Paths

- `products/agent_engineering/contracts.py`
- `products/agent_engineering/schemas/`
- `products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json`
- `products/agent_engineering/fixtures/source-packets/physical-ai-top-opportunities.source-packet.json`
- `products/agent_engineering/fixtures/benchmarks/physical-ai-evaluation.benchmark.json`

### Phases

1. Finalize schema names and required fields.
2. Add validator coverage for all contract types.
3. Add example contracts for Physical AI, GitHub review, source-packet extraction, and leader review.
4. Add docs and issue-template snippets.

### Acceptance Criteria

- `python3 -m products.agent_engineering.validator <contract>` validates seeded contracts.
- Failing source packet, external-action request, and missing review-state cases are blocked.
- Every future `agent:ready` issue can reference these contracts.

### Red Lines

No external submission, live credential use, public launch, customer data, CUI/classified data, live vendor integration, autonomous approval, or broad builder assignment.
