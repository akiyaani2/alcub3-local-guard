# ALCUB3 Agent Engineering Contracts

This package is the repo-local contract layer for ALCUB3 agent-engineering work.

It turns broad agent work into explicit, reviewable units:

- `TaskDescriptor`: what an agent or provider adapter is allowed to do.
- `SourcePacket`: the exact sources and artifacts the task may use.
- `BenchmarkSuite`: the success, failure, and negative cases for the task family.
- `ResultManifest`: the proof object returned by a provider adapter or harness job.
- `ReviewState`: the human and automation gate state for a result.
- `ApprovalRequest`: the non-authorizing packet used to ask the approval authority for a live-action approval.

The control plane remains separate from execution. These contracts define what can safely move
from control-plane routing into provider execution.

## Local Validation

```bash
python3 -m products.agent_engineering.validator products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json
python3 -m products.agent_engineering.validator products/agent_engineering/fixtures/source-packets/physical-ai-top-opportunities.source-packet.json
python3 -m products.agent_engineering.validator products/agent_engineering/fixtures/benchmarks/physical-ai-evaluation.benchmark.json
python3 -m products.agent_engineering.validator --bundle products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json
python3 -m products.agent_engineering.release_manifest
python3 -m products.agent_engineering.schema_inventory
python3 -m products.agent_engineering.readiness
python3 -m products.agent_engineering.execution products/agent_engineering/fixtures/execution-plans/physical-ai-harness.execution-plan.json
python3 -m products.agent_engineering.promotion products/agent_engineering/fixtures/promotions/agent-engineering-epics.dry-run-promotion.json
python3 -m products.agent_engineering.approval_requests
python3 -m products.agent_engineering.promotion_consistency
python3 -m products.agent_engineering.live_boundary_smoke
python3 -m products.agent_engineering.report_safety
python3 -m products.agent_engineering.production_readiness
python3 -m products.agent_engineering.evidence
python3 -m products.agent_engineering.evidence --validate tmp/agent-engineering-evidence-bundle.json
python3 -m products.agent_engineering.release_gate
python3 -m products.agent_engineering.release_report tmp/agent-engineering-release-gate-report.json --clean-managed-cache
```

## Production-Readiness Gates

- contract bundle validation proves the task, source packet, and benchmark agree;
- source-packet compilation proves every referenced source file exists and records
  file hashes;
- provider preflight fails closed when the provider is not registered, not allowed
  by the task, or would require network, credentials, or external actions;
- result validation proves the provider, benchmark metrics, source packet, review
  state, and external-action gate match the task;
- schema-inventory validation proves JSON schemas match the Python contract
  required fields and schema-version constants, including release-gate manifest
  and release-gate report schemas;
- release-manifest validation proves the release-gate command sequence, test
  scope, fixtures, provider manifests, managed temp outputs, and managed cache
  roots, plus evidence-bundle size, release-report size, and command-output
  capture caps, match the checked-in manifest contract;
- approval and credential-scope contracts separate internal dry-runs from live
  provider or external-action work;
- execution plans restrict runnable commands to approved local modules and fail
  closed on network, credentials, external actions, or dirty output dirs;
- dry-run promotion plans inspect local epic bodies before any live GitHub issue
  creation and emit complete issue payloads with source hashes;
- approval-request packets package the exact live-action request, source hashes,
  controls, and approval-record template without authorizing live action;
- promotion-review consistency validation proves the dry-run promotion and
  approval request reference the same reviewed epic titles, paths, and source
  hashes;
- live-boundary smoke tests intentionally attempt the live GitHub promotion path
  and require it to block before any GitHub call can happen;
- readiness audit verifies the seed bundle, source proofs, provider registry,
  local epic inventory, approval gate, credential scope, execution plan, and
  dry-run promotion plus approval-request packet in one command;
- production-readiness reporting declares the current state as
  `local-production-ready` only when schema inventory, readiness, no-network
  execution preflight, dry-run promotion, promotion-review consistency, and
  live-boundary smoke are green while live execution remains blocked pending
  explicit approvals; promotion payloads are represented by source hashes and
  digests rather than embedded issue bodies;
- evidence-bundle reporting records sanitized file hashes, release-gate command
  manifests, compact Git provenance, readiness status, approval-request hashes,
  and promotion payload hashes without command stdout/stderr; evidence bundles
  are schema-inventoried, payload-validated before write, and validated again
  from the persisted JSON artifact inside the release gate, including direct
  rejection of secret-like values, raw stdout/stderr/body fields, and artifacts
  larger than 1 MB. The evidence file set must cover the release-gate workflow,
  every package module, every contract schema, targeted tests, contract
  fixtures, seed task/source/benchmark files, and the release manifest;
- report-safety scanning verifies generated readiness, promotion, approval,
  consistency, evidence, and live-boundary reports do not leak unredacted
  secret-like values; full issue bodies are allowed only in the local dry-run
  promotion report and are excluded from readiness/evidence summaries;
- release-gate reporting runs the full local production validation stack,
  including tests, release-manifest validation, schema inventory, validators,
  approved local execution, dry-run promotion, promotion-review consistency,
  persisted evidence-bundle validation, live-boundary smoke, report-safety scanning, workspace-sprawl guard,
  docs-map health, CI provenance, sanitized command output capture, and
  verified temp-output plus generated-cache cleanup. Captured command
  stdout/stderr are capped at 6,000 characters each.
- release-report validation checks the assembled release-gate artifact before it
  is written, proving its shape, Git provenance, release-manifest digest,
  command sequence, manifest-pinned artifact size caps, managed output digests,
  cleanup fields, and secret-like output redaction match the checked-in release
  manifest. Release reports are capped at 2 MB before write and during
  persisted-file validation, and every captured command stdout/stderr field is
  capped at the manifest-pinned command-output limit. Persisted report
  validation reads those limits from the manifest argument, so alternate
  manifest validation cannot silently fall back to stale code constants.
- execution and live-promotion reports redact secret-like command output before
  writing or printing report JSON.

## CI

`.github/workflows/agent-engineering-release-gate.yml` runs the release gate on
pull requests that touch agent-engineering contracts, harness code, focused
tests, or the matching engineering docs/docs-map surfaces. The workflow has
read-only repository permissions and does not use secrets, live GitHub mutation
commands, provider SDKs, networked execution plans, or live agent calls.
Release-gate reports redact secret-like values from captured command output and
argv before writing the CI artifact. CI also validates the persisted
`tmp/agent-engineering-release-gate-report.json` with
`products.agent_engineering.release_report --clean-managed-cache` before upload,
so the retained artifact is checked as a concrete file and the validation import
does not leave managed Python cache outputs behind. Release reports also include
Git provenance (`head_sha`, branch, dirty flag, and short status list), so a
green artifact can be tied back to the exact source state that produced it.
They also include the release-gate manifest id, digest, and command count, so a
green artifact can be tied back to the exact gate contract that defined the run.

## Provider Adapters

The current registered adapters are deliberately local and no-network:

- `deterministic-script`: production seed adapter for deterministic harness runs.
- `codex-local-review`: dry-run local review adapter stub.
- `local-ollama-review`: guarded localhost-only review adapter.

`local-ollama-review` uses only standard-library HTTP and accepts literal
`http://127.0.0.1` or `http://[::1]` endpoints targeting `/api/generate`. It
rejects hostnames (including `localhost`), credentials, query strings,
non-loopback addresses, and all external-action or credential scopes before it
opens a connection. The adapter also fails closed behind a machine-wide,
file-backed FIFO gate with one active call and two queued callers, rejects
prompts above 7,680 UTF-8 bytes, requests an 8,192-token context with at most
512 output tokens, caps request timeouts at 60 seconds, and sends
`keep_alive=0`. Every attempted model call then verifies via the loopback
`/api/ps` endpoint that the requested model unloaded before the queue slot is
released. A failed cleanup check or abandoned active lease poisons later
admission rather than assuming the resource is safe to reuse.

Successful and blocked model calls write unique, redacted status records under
`artifacts/local-model-guard/` by default. The records contain
the request digest, queue wait, guard policy, cleanup result, and failure class,
but omit prompt and response content. `--status-output` may select a different
proof path.

The checked-in internal dry-run approval expired on 2026-07-08 and remains
non-authorizing. The minimal renewal request at
`fixtures/approval-requests/internal-dry-run-renewal.request.json` requests an
authorized synthetic-local scope without asserting that one exists. Until an
authorized, unexpired internal approval is supplied, a local review returns a
blocked result and does not call Ollama.

The existing execution and production-readiness commands also report the expired
approval as `blocked` / `blocked-pending-internal-renewal` with the same renewal
request path rather than emitting a traceback.

## Local Run/Test/Snapshot/Replay Proof

The generic fixture uses synthetic, public-safe data and does not touch the
GeoTwin or DLA packets. This deterministic replay command requires no model,
network connection, approval, or credentials:

```bash
python3 -m products.agent_engineering.local_runner replay \
  products/agent_engineering/fixtures/local-runner/synthetic-local-review.snapshot.json
```

To create a fresh deterministic snapshot:

```bash
python3 -m products.agent_engineering.local_runner snapshot \
  products/agent_engineering/fixtures/local-runner/synthetic-local-review.task.json \
  --output tmp/synthetic-local-review.snapshot.json
```

An actual local Ollama review remains blocked until a separate authorized,
unexpired `approved-internal-dry-run` record grants
`run localhost-only Ollama review` for the same synthetic task:

```bash
python3 -m products.agent_engineering.local_runner review \
  products/agent_engineering/fixtures/local-runner/synthetic-local-review.task.json \
  --endpoint http://127.0.0.1:11434/api/generate
```

## Live Boundary

Live provider SDK calls, networked execution, credential use, live GitHub issue
creation, external submissions, sponsor/customer outreach, and public launch are
blocked until the repo contains matching live approval records, scoped credential
records, and execution plans.

`products/agent_engineering/fixtures/promotions/agent-engineering-epics.live-promotion.template.json`
defines the live GitHub promotion shape, but it intentionally fails closed with
the current internal dry-run approval. To become usable, it needs an
`approved-external-action` approval record from the approval authority and must remain paired with
the same issue-body source hashes produced by the dry-run report.

`products/agent_engineering/fixtures/approval-requests/live-github-promotion.approval-request.json`
is the current approval packet. It requests live GitHub issue creation, local
GitHub CLI auth, and network access for that action only. It explicitly does not
authorize external submissions, outreach, provider SDK calls, public launch, or
modification/deletion of existing issues.

`python3 -m products.agent_engineering.approval_requests` emits
`APPROVAL_REQUEST_STATUS=approval-required`; it never emits an authorization.
Live action still requires a separate unexpired `ApprovalRecord`.
The live promotion plan must also carry `approval_request_ref`; the promotion
executor verifies that the live approval has the same task, authority, requested
actions, credential/network/external-action flags, and evidence reference as the
reviewed approval request.
The release gate also verifies that the approval request and dry-run promotion
share the same reviewed epic title/path/source-hash set.

The live executor in `products.agent_engineering.promotion` is guarded by all of
the following:

- `mode=live-github`;
- an unexpired `approved-external-action` approval record;
- an `approval_request_ref` bound to the reviewed approval packet;
- exact action, evidence, credential, network, and external-action flag match
  between the approval request and approval record;
- `external_actions_authorized=true`;
- `--execute-live`;
- `--confirm-external-action`;
- `--confirm-repository <repo>` matching the destination repository.

The release gate and CI workflow do not pass those live-execution flags.
If a live promotion is attempted without a valid external-action approval, the
CLI reports `PROMOTION_STATUS=blocked` and exits non-zero before calling GitHub.
`python3 -m products.agent_engineering.live_boundary_smoke` wraps that blocked
attempt and returns green only when the live path fails closed without a
traceback.

No network calls, external credentials, customer data, sponsor data, classified
data, CUI, live vendor integration, public launch, or external submission is
authorized by this package.
