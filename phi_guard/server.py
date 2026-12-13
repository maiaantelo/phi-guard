"""HTTP API and demo page, standard library only.

    python -m phi_guard.server            # http://127.0.0.1:8080
    POST /v1/guard   {"prompt": "...", "documents": ["..."]}
    GET  /v1/audit/verify
"""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .gateway import Gateway, Policy
from .llm import EchoModel, OpenAICompatible

MAX_BODY = 64 * 1024
DEMO = Path(__file__).with_name("demo.html")


def build_gateway() -> Gateway:
    model = OpenAICompatible() if os.environ.get("PHI_GUARD_API_KEY") else EchoModel()
    policy_path = os.environ.get("PHI_GUARD_POLICY")
    return Gateway(model, Policy.load(policy_path) if policy_path else Policy(), os.environ.get("PHI_GUARD_AUDIT", "logs/audit.jsonl"))


GATEWAY = build_gateway()


class Handler(BaseHTTPRequestHandler):
    server_version = "phi-guard"

    def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj: dict) -> None:
        self._send(code, json.dumps(obj).encode())

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            self._send(200, DEMO.read_bytes(), "text/html; charset=utf-8")
        elif self.path == "/v1/audit/verify":
            ok, bad = GATEWAY.audit.verify()
            self._json(200, {"intact": ok, "first_bad_line": bad})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/v1/guard":
            return self._json(404, {"error": "not found"})
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0 or length > MAX_BODY:
            return self._json(413, {"error": f"body must be 1..{MAX_BODY} bytes"})
        try:
            data = json.loads(self.rfile.read(length))
            prompt = data["prompt"]
            documents = data.get("documents", [])
            if not isinstance(prompt, str) or not all(isinstance(d, str) for d in documents):
                raise TypeError
        except (ValueError, KeyError, TypeError):
            return self._json(400, {"error": "expected JSON {prompt: str, documents?: [str]}"})
        self._json(200, GATEWAY.handle(prompt, documents).to_dict())

    def log_message(self, fmt: str, *args) -> None:
        pass  # request lines could contain PHI in query strings; the audit log is the record


def main() -> None:
    host, port = os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "8080"))
    print(f"PHI Guard on http://{host}:{port}  (model: {getattr(GATEWAY.model, 'name', 'custom')})")
    ThreadingHTTPServer((host, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
