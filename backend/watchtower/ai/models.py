"""Language-model adapters behind one port (LanguageModel.complete_json).

  OpenAICompatible  OpenAI or any OpenAI-compatible API (e.g. Groq) via base_url
  NoModel           AI switched off: everything falls back to templates
  ScriptedModel     deterministic answers for the lab and tests

The model never receives tenant secrets or internal data: only public facts
already stored as evidence. Answers are cached by input hash, so the same
explanation is never paid for twice.
"""
from __future__ import annotations

import hashlib
import threading
import json
import os
import urllib.error
import urllib.request
from typing import Any, Callable

from ..net import SourceUnavailable


class ModelUnavailable(SourceUnavailable):
    pass


class _Cached:
    def __init__(self) -> None:
        self.cache: dict[str, dict[str, Any]] = {}
        self.calls = 0
        self.cache_hits = 0
        self.tokens = 0
        self.lock = threading.Lock()          # explanations run in parallel; counters stay exact

    def complete_json(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        key = hashlib.sha256(json.dumps([system, user, schema], sort_keys=True).encode()).hexdigest()
        with self.lock:
            if key in self.cache:
                self.cache_hits += 1
                return self.cache[key]
            self.calls += 1
        out = self._complete(system, user, schema)
        with self.lock:
            self.cache[key] = out
        return out

    def _complete(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError


class OpenAICompatible(_Cached):
    """Chat Completions with a strict JSON schema, so output is always parseable."""

    def __init__(self, api_key: str, model: str, base_url: str = "https://api.openai.com/v1",
                 timeout: float = 60.0, name: str = "openai") -> None:
        super().__init__()
        self.api_key, self.model, self.base_url, self.timeout, self.name = api_key, model, base_url.rstrip("/"), timeout, name

    def _complete(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "response_format": {"type": "json_schema",
                                "json_schema": {"name": "answer", "schema": schema, "strict": True}},
            "temperature": 0,
        }
        try:
            data = self._post(body)
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:300] if hasattr(e, "read") else str(e)
            if e.code == 400 and "temperature" in detail:
                body.pop("temperature")              # some reasoning models only accept the default
                try:
                    data = self._post(body)
                except urllib.error.HTTPError as e2:
                    raise ModelUnavailable(f"{self.name}: HTTP {e2.code}") from e2
            else:
                raise ModelUnavailable(f"{self.name}: HTTP {e.code}: {detail}") from e
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as e:
            raise ModelUnavailable(f"{self.name}: {e}") from e
        with self.lock:
            self.tokens += int((data.get("usage") or {}).get("total_tokens", 0))
        return json.loads(data["choices"][0]["message"]["content"])


    def _post(self, body: dict[str, Any]) -> dict[str, Any]:
        req = urllib.request.Request(f"{self.base_url}/chat/completions", data=json.dumps(body).encode(),
                                     headers={"Authorization": f"Bearer {self.api_key}",
                                              "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read())


class NoModel(_Cached):
    name, model = "none", None

    def _complete(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        raise ModelUnavailable("AI disabled (no model configured)")


class ScriptedModel(_Cached):
    """Lab model: a function decides the answer, so tests are repeatable.
    It can be told to behave like a model fooled by injected text."""

    name, model = "lab-scripted", "deliberately gullible test model"

    def __init__(self, responder: Callable[[str, str, dict[str, Any]], dict[str, Any]]) -> None:
        super().__init__()
        self.responder = responder

    def _complete(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        return self.responder(system, user, schema)


def model_from_env() -> _Cached:
    """LLM_PROVIDER=openai|groq|none, with keys from the environment (never from code)."""
    provider = os.environ.get("LLM_PROVIDER", "none").lower()
    if provider == "openai" and os.environ.get("OPENAI_API_KEY") and os.environ.get("OPENAI_MODEL_SMALL"):
        return OpenAICompatible(os.environ["OPENAI_API_KEY"], os.environ["OPENAI_MODEL_SMALL"])
    if provider == "groq" and os.environ.get("GROQ_API_KEY") and os.environ.get("GROQ_MODEL"):
        return OpenAICompatible(os.environ["GROQ_API_KEY"], os.environ["GROQ_MODEL"],
                                base_url="https://api.groq.com/openai/v1", name="groq")
    return NoModel()
