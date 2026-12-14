# VulnIQ management discussion — speaker notes

## Opening (30–45 seconds)
VulnIQ is a prototype for reducing the manual effort between a vulnerability scanner finding an issue and an engineer knowing what to do next. It does not replace scanners or security engineers. It connects scanner evidence, AI-assisted analysis, prioritisation, reusable remediation knowledge and a clear human review step.

## Problem
Today, scanners produce findings, but teams still need to understand which package is affected, why it matters to the service, which fix is appropriate, what compatibility risks exist and how to prove the issue is resolved. Similar issues can be investigated repeatedly because previous fixes and evidence are spread across tickets, pull requests and engineers' knowledge.

## What I have built
The local prototype accepts a Docker image and uses Trivy to produce vulnerability findings. It normalises the scanner output into a consistent schema, orchestrates investigation, impact assessment and remediation through LangGraph, calculates a transparent risk heuristic in Python, retrieves historical remediation cases and creates JSON, Markdown and HTML reports. Human review is required. The prototype does not patch or deploy anything.

Version 3 adds hybrid memory: SQLite keeps exact, structured remediation records; ChromaDB retrieves semantically related cases using embeddings generated locally by Ollama. Exact matches are distinguished from semantic candidates. The HTML report carries a job ID and creation timestamp and makes the issue, recommendation, prior occurrence and next action visible.

## Why hybrid memory
A vector database is good at finding related language and similar case narratives. It is not a reliable authority for whether two CVEs or package fixes are equivalent. Exact security identifiers and package context should be queried structurally. Semantic retrieval can surface additional runbooks or similar cases, but engineers must validate them. This is why the design uses both.

## Proposed integration
A CI pipeline or security request sends an image reference to a small API. A Cloud Run worker runs Trivy and the LangGraph workflow. Pub/Sub can decouple job submission from processing. Vertex AI supplies model inference; Cloud SQL stores structured cases and workflow checkpoints; a vector store supports semantic retrieval; Cloud Storage stores scanner artefacts and reports. IAM, Secret Manager, Cloud Logging and Monitoring provide security and operations. Start with one worker, not a fleet of agent microservices.

## Organisational benefits to test
1. Reduce time spent interpreting and researching findings.
2. Improve consistency and completeness of remediation recommendations.
3. Preserve validated remediation knowledge across teams and services.
4. Improve traceability through evidence, job IDs, timestamps and reviewer decisions.
5. Create measurable feedback loops to improve recommendations over time.

These are hypotheses for a pilot, not quantified savings claims yet.

## Pilot proposal
Choose one application or image family and one CI pipeline. Review 20–30 findings with security and application engineers. Require human approval. Measure triage time, recommendation acceptance, post-fix validation pass rate, unsupported recommendations and historical retrieval precision. Do not enable automatic patching or deployment in the pilot.

## Ask from management
Sponsor a time-boxed pilot, nominate a security owner and an engineering partner, and agree on the success metrics. At the end, use measured results to decide whether to invest in GCP hardening and broader integration.

## Important honesty / current limitations
The prototype has parser and unit-test coverage, but the live Trivy + Ollama + LangGraph end-to-end path still needs to be run in the target environment. Historical fix validation is currently human-attested; independent ingestion of post-fix scanner and CI evidence is future work. GCP integration, ticketing integration, RAG over internal runbooks and automatic code patches are not implemented.
