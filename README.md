# VulnIQ Local v2 — Trivy + Ollama + LangGraph

Local vulnerability-analysis POC. Trivy scans a container image and emits real scanner findings. VulnIQ normalises those findings into the existing Pydantic contract, analyses selected findings with three Ollama agents, calculates a transparent Python risk heuristic, pauses for human approval, and writes a readable remediation report.

**Safety:** VulnIQ does not execute fixes, modify images, deploy containers, or prove that a fix works. A human must implement the change and run a post-fix scan and regression tests. Only then can a reviewer choose to save a human-attested validated precedent to the local SQLite solution memory.

## Architecture

```text
Public/local container image
          |
          v
      Trivy CLI  ----> Trivy vulnerability DB / vendor advisories
          |
          v
   Raw Trivy JSON report
          |
          v
 trivy_scanner.py (normalisation)
          |
          v
 Pydantic Finding contract
          |
          v
 LangGraph workflow
   1. Investigation Agent (Ollama)
   2. Impact Agent (Ollama)
   3. Deterministic Python risk engine
   4. Prior-solution lookup (SQLite)
   5. Remediation Agent (Ollama)
   6. Human approval interrupt
          |
          v
 Human-readable Markdown + machine-readable JSON
          |
          v
 SQLite validated-solution memory
```

## Requirements

- macOS, Python 3.11+
- Ollama and a model that fits your machine (for a 16 GB Mac, start with `qwen2.5:3b`)
- Trivy CLI
- Internet access for the initial Trivy vulnerability database download and pulling public images

## 1. Install Trivy on macOS

```bash
brew install trivy
trivy --version
```

## 2. Start Ollama

```bash
ollama serve
# another terminal
ollama pull qwen2.5:3b
ollama list
```

Set `.env`:

```env
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_MODEL=qwen2.5:3b
OLLAMA_TIMEOUT_SECONDS=180
OUTPUT_DIR=outputs
```

## 3. Install VulnIQ

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env
```

Edit `.env` after copying if needed.

## 4. Scan a public image and analyse the top finding

Start with a public image tag that is intentionally old enough to be useful for a learning scan:

```bash
python -m vulniq --scan-image python:3.10-slim --limit 1
```

Trivy will scan the image's OS and language packages for known vulnerabilities. It does not need to run the application inside the image. Depending on the local image cache and registry access, Trivy may fetch image layers and vulnerability database updates.

To analyse more than one finding:

```bash
python -m vulniq --scan-image python:3.10-slim --limit 3
```

Each selected finding invokes the 3-agent workflow and asks for a human review. Keep `--limit 1` for the first run on a 16 GB Mac because each finding invokes the LLM multiple times.

## 5. Output files

```text
outputs/
  scans/
    trivy_python_3.10-slim.json
    trivy_python_3.10-slim_normalised.json
  <finding-id>_<timestamp>.json
  <finding-id>_<timestamp>.md
  vulniq_memory.db
```

- Raw Trivy JSON: original scanner output and provenance.
- Normalised JSON: findings mapped into VulnIQ's Pydantic `Finding` contract.
- Markdown report: plain-language issue, affected package/version, scanner severity/CVSS, impact, recommended steps, verification and rollback.
- SQLite DB: historical solutions only after the reviewer attests that the fix was applied and the post-fix scan and regression tests passed.

## 6. Analyse a saved normalised finding

```bash
python -m vulniq --input path/to/finding.json
```

## 7. Tests

```bash
pytest -q
```

Tests cover schema validation, risk calculation, Ollama request handling, Trivy JSON normalisation, and SQLite solution lookup. The integration scan requires Trivy and network/registry access; the LLM workflow requires Ollama and LangGraph dependencies installed locally.

## 8. How prior-solution memory works

The POC uses SQLite. Before the Remediation Agent runs, it looks for prior validated cases with an exact match on vulnerability ID and package name. Matching records are passed to the agent as historical precedents. The agent is instructed not to assume the old fix applies to a different image, package version, distribution, or compatibility context.

After the human approves a proposal, VulnIQ asks whether the fix was actually applied and whether a clean post-fix scan and regression tests completed. Only an explicit `yes` saves the precedent, together with the reviewer and a validation evidence note. This is human-attested, not independently verified by the application.

The local lookup is intentionally exact-match only. A later version can add package URL (PURL), ecosystem, distro, image digest, app/framework version, environment, fix commit, test result, and VEX status. Hybrid retrieval can be added after this structured matching layer.

## 9. Important limitations

- Trivy reports known vulnerabilities; it does not prove that the vulnerable code path is reachable or exploitable in your application.
- Scanner data sources and package coverage vary by ecosystem and vendor. Check the advisory link and the scanner's data-source metadata.
- A missing `FixedVersion` means the scanner did not provide a fixed version; do not ask the model to invent one.
- The POC's risk score is an uncalibrated heuristic, not CVSS or exploit probability.
- The POC analyses the top N findings only, based on severity and CVSS. It is not yet a full batch triage platform.
- `revise` is recorded but proposal regeneration is not implemented yet.
- The solution memory uses a local SQLite database and human-attested validation. It is not multi-user or production-grade.
- Never use a public demo image as a proxy for your production application's risk. Scan the exact image digest that you build and deploy.

## 10. Scale path

Keep the `Finding` contract and agent input/output schemas stable. Replace the Trivy CLI adapter with scanner connectors or a scanner service; Ollama with a Vertex AI provider implementing the same structured-generation interface; SQLite with PostgreSQL/Cloud SQL; MemorySaver with a PostgreSQL LangGraph checkpointer; local CLI with FastAPI; local reports with Cloud Storage; and direct invocation with Pub/Sub + Cloud Run workers. Add authenticated reviewer identity, RBAC, tenant isolation, immutable audit events, retries, idempotency, monitoring and policy controls before production use.
