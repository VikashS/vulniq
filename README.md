# VulnIQ Local — Ollama + LangGraph

Local-only vulnerability analysis POC. It analyses scanner JSON using three specialist agents,
a deterministic risk engine and a human approval interrupt. It never runs scanners or applies fixes.

## Requirements
Python 3.11+, Ollama, and a model that fits your hardware. 16 GB RAM is a practical starting point
for many 7B quantized models; try a 3B model on smaller machines.

## 1. Start Ollama and pull model
```bash
ollama serve
# another terminal
ollama pull qwen2.5:7b
ollama list
```
For lower memory use `ollama pull qwen2.5:3b` and set `OLLAMA_MODEL=qwen2.5:3b`.

## 2. Install
```bash
python -m venv .venv
# macOS/Linux
source .venv/bin/activate
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
pip install -e ".[dev]"
cp .env.example .env
```

## 3. Run
```bash
python -m vulniq
# or
python -m vulniq --input examples/sample_finding.json
```
At the review prompt enter `approve`, `reject`, or `revise`. Reports are written to `outputs/`.

## 4. Test
```bash
pytest -q
```
Tests mock the Ollama HTTP call; they do not need a running model.

## Workflow
1. Validate finding with Pydantic.
2. Investigation agent assesses validity and evidence gaps.
3. Impact agent describes technical/business consequences and unknowns.
4. Python risk engine calculates a transparent heuristic score.
5. Remediation agent proposes safe steps, tests and rollback.
6. LangGraph pauses for a human decision.
7. Write JSON and Markdown reports.

## Configuration
Set `OLLAMA_BASE_URL`, `OLLAMA_MODEL`, `OLLAMA_TIMEOUT_SECONDS`, `OUTPUT_DIR` in `.env`.

## Scaling
Keep Pydantic schemas stable. Replace OllamaClient with Vertex adapter, MemorySaver with a
PostgreSQL checkpointer, CLI with FastAPI, JSON files with scanner connectors and object storage,
and local invocation with queued workers. Add authenticated reviewer identity, RBAC and append-only
audit records before real use.

## Limitations
Sample data is synthetic. Model output may be wrong; verify advisories and fixed versions. Risk score
is an uncalibrated research heuristic. Approval only approves a proposal for validation, not a fix.
No external data is retrieved by this POC and no remediation is executed.
