#!/usr/bin/env python3
"""Loopback OpenAI-compatible fake server for CLI AI integration tests."""

from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _FakeHandler(BaseHTTPRequestHandler):
    server: "_FakeServer"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        self.server.record(body, self.path, dict(self.headers))
        if self.server.mode == "error":
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error":"fake server failure"}')
            return
        if self.server.mode == "malformed":
            content = "this is not json"
        else:
            content = json.dumps({"findings": self.server.candidates})
        payload = {
            "id": "chatcmpl-fake",
            "object": "chat.completion",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": content},
                    "finish_reason": "stop",
                }
            ],
        }
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


class _FakeServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], mode: str, candidates: list[dict]):
        super().__init__(address, _FakeHandler)
        self.mode = mode
        self.candidates = candidates
        self.request_count = 0
        self.bodies: list[str] = []
        self.paths: list[str] = []
        self.headers: list[dict[str, str]] = []

    def record(self, body: str, path: str, headers: dict[str, str]) -> None:
        self.request_count += 1
        self.bodies.append(body)
        self.paths.append(path)
        self.headers.append(headers)

    @property
    def last_body(self) -> str:
        return self.bodies[-1] if self.bodies else ""


class FakeAIServer:
    """A tiny loopback server that records every request body in memory."""

    def __init__(self, *, mode: str = "ok", candidates: list[dict] | None = None):
        self._server = _FakeServer(("127.0.0.1", 0), mode, list(candidates or []))
        self._thread: threading.Thread | None = None

    @property
    def mode(self) -> str:
        return self._server.mode

    @mode.setter
    def mode(self, value: str) -> None:
        self._server.mode = value

    @property
    def candidates(self) -> list[dict]:
        return self._server.candidates

    @candidates.setter
    def candidates(self, value: list[dict]) -> None:
        self._server.candidates = value

    @property
    def request_count(self) -> int:
        return self._server.request_count

    @property
    def bodies(self) -> list[str]:
        return self._server.bodies

    @property
    def last_body(self) -> str:
        return self._server.last_body

    @property
    def paths(self) -> list[str]:
        return self._server.paths

    @property
    def headers(self) -> list[dict[str, str]]:
        return self._server.headers

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def start(self) -> "FakeAIServer":
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> "FakeAIServer":
        return self.start()

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()
    server = _FakeServer(("127.0.0.1", args.port), "ok", [])
    print(server.server_address[1], flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
