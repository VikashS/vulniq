from vulniq.ollama_client import OllamaClient
from vulniq.schemas import Investigation

class FakeResponse:
    def raise_for_status(self): pass
    def json(self):
        return {"message":{"content":'{"status":"likely","summary":"test","affected_conditions":[],"evidence_gaps":[],"references_to_verify":[]}'}}

def test_structured_client(monkeypatch):
    monkeypatch.setattr("httpx.post", lambda *a, **k: FakeResponse())
    result=OllamaClient().generate_structured("system", {"finding":"x"}, Investigation)
    assert result.status == "likely"
