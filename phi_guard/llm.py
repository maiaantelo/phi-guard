"""Model backends. The gateway only needs a callable: messages -> reply text.

- EchoModel: offline stand-in used by tests and the demo. It answers from the
  redacted prompt, so you can see exactly what a real model would receive.
- OpenAICompatible: any /chat/completions endpoint (OpenAI, Azure OpenAI,
  Ollama, vLLM). Uses only the standard library.
"""

from __future__ import annotations

import json
import os
import urllib.request


class EchoModel:
    """Deterministic fake model for demos and tests."""

    name = "echo"

    def __call__(self, messages: list[dict]) -> str:
        user = messages[-1]["content"]
        return f"Summary prepared from the de-identified note: {user[:400]}"


class OpenAICompatible:
    """Minimal client for OpenAI-style chat completion APIs."""

    def __init__(self, base_url: str | None = None, api_key: str | None = None, model: str | None = None):
        self.base_url = (base_url or os.environ.get("PHI_GUARD_BASE_URL", "https://api.openai.com/v1")).rstrip("/")
        self.api_key = api_key or os.environ.get("PHI_GUARD_API_KEY", "")
        self.name = model or os.environ.get("PHI_GUARD_MODEL", "gpt-4o-mini")

    def __call__(self, messages: list[dict]) -> str:
        body = json.dumps({"model": self.name, "messages": messages, "temperature": 0}).encode()
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=body,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}", "api-key": self.api_key},
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.load(resp)["choices"][0]["message"]["content"]
