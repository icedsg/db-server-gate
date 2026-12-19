"""A small HTTP API for agents. Standard library only.

    GET  /v1/allowed    -> the caller's grant, per database
    POST /v1/query      -> {"database": "...", "sql": "one statement"}
    POST /v1/describe   -> {"database": "..."}   table structure, never rows
    GET  /healthz       -> {"ok": true} (no token)

The token travels as `Authorization: Bearer <token>`. The gate speaks plain HTTP: keep it on a private network or
put TLS in front of it.
"""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .gate import Gate

MAX_BODY = 256 * 1024
HTTP_STATUS = {"denied": 403, "limit": 429, "error": 422}


def make_handler(gate: Gate):
    class Handler(BaseHTTPRequestHandler):
        server_version = "db-server-gate"

        def log_message(self, *args):   # the audit log is the record
            pass

        def _send(self, code: int, body: dict) -> None:
            data = json.dumps(body, default=str).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _token(self) -> str:
            kind, _, value = self.headers.get("Authorization", "").partition(" ")
            return value.strip() if kind.lower() == "bearer" else ""

        def do_GET(self):
            if self.path == "/healthz":
                return self._send(200, {"ok": True})
            if self.path == "/v1/allowed":
                allowed = gate.allowed(self._token())
                if allowed is None:
                    return self._send(401, {"error": "unknown token"})
                return self._send(200, {"allowed": allowed})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path not in ("/v1/query", "/v1/describe"):
                return self._send(404, {"error": "not found"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 < length <= MAX_BODY:
                return self._send(400, {"error": f"send a JSON body of at most {MAX_BODY} bytes"})
            try:
                body = json.loads(self.rfile.read(length))
            except ValueError:
                return self._send(400, {"error": "the body is not JSON"})
            if not isinstance(body, dict) or not isinstance(body.get("database"), str):
                return self._send(400, {"error": "database is required"})
            unknown = gate.allowed(self._token()) is None
            if self.path == "/v1/describe":
                result = gate.describe(self._token(), body["database"])
            elif not isinstance(body.get("sql"), str):
                return self._send(400, {"error": "sql is required"})
            else:
                result = gate.query(self._token(), body["database"], body["sql"])
            if unknown:
                return self._send(401, {"error": "unknown token"})
            self._send(HTTP_STATUS.get(result["status"], 200), result)

    return Handler


def serve(gate: Gate, host: str = "127.0.0.1", port: int = 8792) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(gate))
