## EPIC: Physical AI Research Evaluation Harness

Build the first executable testbed for the agent-engineering operating model.

### Goal

Generate auditable, review-gated Physical AI evaluation bundles for GeoTwin, DLA, NSF, DON, and Synthetic Scenario Studio using synthetic/public-safe inputs.

### Owners

- Engineering: Harness Engineering Lead
- Architecture: Architecture Lead
- Data/provenance: Evaluation & Provenance Lead
- Research gate: Research Gate Lead

### Current Seed Paths

- `products/physical_ai_research_evaluation_harness/harness.py`
- `products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json`
- `tests/test_physical_ai_research_evaluation_harness.py`

### Phases

1. Validate the task, source packet, and benchmark suite.
2. Generate deterministic lane results for GeoTwin, DLA, NSF, and DON.
3. Emit `result_manifest.json`, `evaluation_bundle.json`, and `lane_results.json`.
4. Add adapter stubs that map existing local prototypes into the shared bundle.

### Acceptance Criteria

- Harness runs without network calls.
- Result manifest validates.
- Every lane has source refs, claim boundaries, red lines, and human-review state.
- Output is internal-only and external actions are blocked.

### Red Lines

No sponsor/customer data, no live vendor APIs, no satellite tasking, no operational decisions, no compliance/readiness/ROI claims, no public launch, and no submission authorization.
