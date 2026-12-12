# Physical AI Research Evaluation Harness

This is the first executable testbed for the ALCUB3 agent-engineering operating
model.

It is intentionally local and no-network. The harness reads a `TaskDescriptor`,
validates the referenced `SourcePacket` and `BenchmarkSuite`, compiles
source-file proofs, runs lane adapters for GeoTwin, DLA, NSF, and DON, and emits
a `ResultManifest` plus an evaluation bundle.

## Run

```bash
python3 -m products.physical_ai_research_evaluation_harness.harness \
  --task products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json \
  --output tmp/physical-ai-evaluation
```

To exercise the provider-adapter contract without live SDK calls:

```bash
python3 -m products.physical_ai_research_evaluation_harness.harness \
  --task products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json \
  --output tmp/physical-ai-evaluation \
  --provider deterministic-script \
  --provider codex-local-review \
  --provider local-ollama-review
```

The multi-provider run emits:

- `result_manifest.json`
- `evaluation_bundle.json`
- `lane_results.json`
- `adapter_comparison.json`
- `provider_results/*.result_manifest.json`

All provider adapters are preflighted through
`products.agent_engineering.adapters`. Unsupported or unapproved providers fail
closed before work starts.

## Boundaries

This harness does not authorize public launch, external submissions, sponsor
outreach, live vendor integrations, customer-data ingestion, classified/CUI
handling, compliance claims, operational readiness claims, ROI claims, satellite
tasking, or autonomous control.
