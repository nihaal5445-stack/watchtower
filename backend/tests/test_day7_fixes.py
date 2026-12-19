import json
import os
import urllib.error

from watchtower.ai.models import OpenAICompatible
from watchtower.envfile import load_env


def test_env_file_loads_without_overriding(tmp_path, monkeypatch):
    f = tmp_path / "w.env"
    f.write_text("# comment\nLLM_PROVIDER=openai\nexport OPENAI_MODEL_SMALL='m1'\nKEEP=from-file\n")
    monkeypatch.setenv("WATCHTOWER_ENV", str(f))
    monkeypatch.setenv("KEEP", "from-shell")
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    monkeypatch.delenv("OPENAI_MODEL_SMALL", raising=False)
    assert load_env() == str(f)
    assert os.environ["LLM_PROVIDER"] == "openai" and os.environ["OPENAI_MODEL_SMALL"] == "m1"
    assert os.environ["KEEP"] == "from-shell"


def test_model_retries_without_temperature(monkeypatch):
    calls = []

    class Resp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self):
            return json.dumps({"choices": [{"message": {"content": '{"ok": true}'}}], "usage": {}}).encode()

    class Err(urllib.error.HTTPError):
        def read(self):
            return b'{"error": {"message": "Unsupported value: temperature"}}'

    def fake(req, timeout):
        body = json.loads(req.data)
        calls.append("temperature" in body)
        if "temperature" in body:
            raise Err(req.full_url, 400, "bad", {}, None)
        return Resp()

    monkeypatch.setattr("urllib.request.urlopen", fake)
    assert OpenAICompatible("k", "m").complete_json("s", "u", {}) == {"ok": True}
    assert calls == [True, False]


def test_lookalike_deep_checks_are_capped_and_reported(monkeypatch):
    import watchtower.pipeline.lookalikes as lk
    from watchtower.cli import run_all

    monkeypatch.setattr(lk, "MAX_DEEP_CHECKS", 1)
    p = run_all("demo-bank", lab=True, ai=False)
    assert sum(1 for a in p.assets.values() if "lookalike" in a.flags) == 1
    assert any("more live variants not examined" in g for g in p.gaps)
