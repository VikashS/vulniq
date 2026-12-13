# VulnIQ v2 architecture notes

## Chosen pattern

A deterministic, stateful graph workflow with specialist LLM nodes and explicit human approval. This is not a free-running autonomous agent swarm.

## Why LangGraph

The use case has a known sequence, shared structured state, conditional end states, a human interrupt, and a requirement to resume the same run. LangGraph is used as the workflow runtime. LangChain can still be used for model/provider integrations, document loaders, retrievers and tool abstractions; it is not required for this graph.

## Vulnerability source of truth

Trivy inspects the image's OS and application package inventory and matches package/version data against its vulnerability database and ecosystem/vendor advisory sources. Trivy's JSON report carries vulnerability ID, package, installed/fixed versions, severity, CVSS details (where available), target, primary advisory URL and data-source metadata. The scanner is the source of the detection record; the vendor advisory/OSV/NVD record is the source to verify the vulnerability's applicability and fix details.

OSV API can later enrich supported package ecosystems by querying package name + ecosystem + version. It is not a universal replacement for vendor OS package advisories. Avoid treating a no-result from OSV as proof of no vulnerability.

## Intelligence and memory

There are three different forms of information and they should not be conflated:

1. Current-run state: investigation, impact, risk, remediation, approval. Held in LangGraph state/checkpoints.
2. Historical solution memory: structured, human-attested successful fixes. Local POC uses SQLite exact matching on vulnerability ID + package.
3. General knowledge retrieval: security advisories, vendor docs, internal runbooks and past tickets. Future RAG index should store source URI, publication/update date, retrieval time, package identity, version range and content hash.

A previous remediation is a precedent, not a command. Reuse requires matching vulnerability/package and checking distro, installed version, target image, dependency graph and compatibility. A fix is validated only after rebuild, post-fix scan, regression tests and reviewer evidence.

## Future production design

- Ingestion: authenticated scanner webhooks / scheduled scans / CI pipeline.
- Queue: Pub/Sub, event ID idempotency and dead-letter queue.
- Workflow: Cloud Run worker running LangGraph with durable PostgreSQL checkpointer.
- Model: provider interface; Ollama locally, Vertex AI in GCP.
- Knowledge: Cloud SQL structured case records; vector/hybrid search for approved internal docs and prior case notes; object storage for raw scan artifacts.
- Approval: authenticated API/UI, RBAC, append-only audit records.
- Execution: separate restricted remediation service; allowlisted actions only after explicit approval. No LLM shell access.
- Evaluation: expert-labelled dataset; evidence correctness, affected/not-affected classification, fix correctness, top-k prioritisation, regression tests, latency and cost.
