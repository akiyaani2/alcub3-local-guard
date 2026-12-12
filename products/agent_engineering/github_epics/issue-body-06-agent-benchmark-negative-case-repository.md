## EPIC: Agent Benchmark and Negative-Case Repository

Create benchmark suites that measure agent/provider behavior before autonomous work is assigned.

### Goal

Every task family has success, failure, malformed-input, stale-source, unsupported-claim, and missing-proof cases.

### Owners

- Metrics: Evaluation & Provenance Lead
- Lifecycle gates: Agent Lifecycle Lead
- Test implementation: Harness Engineering Lead

### Current Seed Path

- `products/agent_engineering/fixtures/benchmarks/physical-ai-evaluation.benchmark.json`

### Phases

1. Define benchmark-suite fields.
2. Add Physical AI evaluation benchmark.
3. Add source-packet extraction benchmark.
4. Add leader-review benchmark.
5. Add provider-adapter benchmark.

### Acceptance Criteria

- Every benchmark has at least one negative case.
- Benchmark validation blocks duplicate or missing case IDs.
- Result manifests include benchmark refs and negative-case count.

### Red Lines

Benchmarks are not proof of public readiness, customer value, compliance, or submission approval.
