import json

import httpx
from pydantic import BaseModel

from vulniq.config import settings


class OllamaError(RuntimeError):
    pass


class OllamaClient:
    """Ollama /api/chat adapter using JSON-schema constrained output."""

    def __init__(self, base_url=None, model=None, timeout=None):
        self.base_url = (base_url or settings.ollama_base_url).rstrip("/")
        self.model = model or settings.ollama_model
        self.timeout = timeout or settings.ollama_timeout_seconds

    def health(self) -> bool:
        try:
            r = httpx.get(f"{self.base_url}/api/tags", timeout=5)
            r.raise_for_status()
            return True
        except httpx.HTTPError:
            return False

    def generate_structured(
        self, system_prompt: str, user_payload: dict, schema: type[BaseModel]
    ):
        body = {
            "model": self.model,
            "stream": False,
            "format": schema.model_json_schema(),
            "options": {"temperature": 0.1},
            "messages": [
                {"role": "system", "content": system_prompt},
                {
                    "role": "user",
                    "content": json.dumps(user_payload, ensure_ascii=False),
                },
            ],
        }
        try:
            r = httpx.post(f"{self.base_url}/api/chat", json=body, timeout=self.timeout)
            r.raise_for_status()
            content = r.json()["message"]["content"]
            return schema.model_validate(json.loads(content))
        except httpx.HTTPStatusError as exc:
            raise OllamaError(
                f"Ollama HTTP {exc.response.status_code}: {exc.response.text[:800]}"
            ) from exc
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            raise OllamaError(
                f"Invalid Ollama response ({type(exc).__name__}); check model and Ollama service"
            ) from exc
