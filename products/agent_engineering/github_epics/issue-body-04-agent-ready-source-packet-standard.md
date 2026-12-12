## EPIC: Agent-Ready Source Packet Standard

Create the source-packet standard that makes opportunity, product, research, and engineering tasks machine-readable and reviewable.

### Goal

No task receives `agent:ready` until a source packet identifies the allowed docs, PDFs, issue bodies, source URLs, claims, red lines, and review authorities.

### Owners

- Routing: Routing Lead
- Research packets: Research Gate Lead
- Standards: Governance & Standards Lead
- Opportunity/product mapping: Domain Mapping Lead

### Current Seed Path

- `products/agent_engineering/fixtures/source-packets/physical-ai-top-opportunities.source-packet.json`

### Phases

1. Define required source-packet fields.
2. Add source-packet examples for top opportunities.
3. Add a source-packet checklist to local issue bodies.
4. Add missing-source-packet negative test.

### Acceptance Criteria

- Every packet has source refs, paths, allowed use, claim boundaries, red lines, and opportunity refs.
- Packet validation blocks empty sources and external-use ambiguity.
- Agent build issues can cite a packet path directly.

### Red Lines

No source packet may authorize external outreach, submission, spend, credential use, public claims, customer data, classified/CUI handling, or live integrations.
