# Architecture

Runtime: CLI -> Pydantic Finding -> LangGraph -> InvestigationAgent -> ImpactAgent -> deterministic
Python risk engine -> RemediationAgent -> LangGraph interrupt -> human decision -> JSON/Markdown report.

Each agent has a narrow responsibility and typed Pydantic output. Agents do not call each other;
the graph owns sequencing and shared state. OllamaClient is the model adapter boundary. The LLM
has no shell, filesystem, cloud or arbitrary tool access. Scanner input is untrusted data.

Scale by replacing OllamaClient with another provider adapter, MemorySaver with a persistent
PostgreSQL checkpointer, CLI with FastAPI, local files with durable object storage, and synchronous
invocation with queued workers. Preserve schemas and agent contracts. Keep remediation execution
in a separate allowlisted sandbox with explicit authorization.
