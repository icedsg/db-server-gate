"""An MCP server (stdio) for agents whose client speaks the Model Context Protocol. Standard library only.

It is a thin client of a running gate's HTTP API: it never loads a policy and never opens a database connection,
so the agent's machine holds no policy, connection string or audit log. The token comes from DB_SERVER_GATE_TOKEN
when it starts.

    db-server-gate mcp --url http://127.0.0.1:8792

Tools: `allowed` (what this token may do), `describe` (table structure of one database, never rows) and `query`
(one SQL statement). Messages are JSON-RPC 2.0, one per line.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

from . import __version__

PROTOCOL = "2025-06-18"
TOOLS = [
    {
        "name": "allowed",
        "description": "List the databases this agent may use on the gate and, per database, the tables and "
                       "columns it may read, insert into, update, delete from, create or alter. Call it first; "
                       "nothing outside this list can be run.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "describe",
        "description": "Show the structure of the tables in this agent's grant on one database: columns, types, "
                       "nullability, defaults and which columns it may read. It never returns rows.",
        "inputSchema": {
            "type": "object",
            "properties": {"database": {"type": "string"}},
            "required": ["database"],
            "additionalProperties": False,
        },
    },
    {
        "name": "query",
        "description": "Run one SQL statement on one database, e.g. database 'content', sql 'select id, slug "
                       "from articles order by id desc limit 5'. One statement per call, no transactions. The "
                       "gate parses it and refuses anything outside the policy; it runs with a time limit and a "
                       "row cap. The result has a status: done, denied, limit or error, and for a SELECT the "
                       "columns, rows and whether the rows were truncated.",
        "inputSchema": {
            "type": "object",
            "properties": {"database": {"type": "string"}, "sql": {"type": "string"}},
            "required": ["database", "sql"],
            "additionalProperties": False,
        },
    },
]


class Client:
    """Calls the gate's HTTP API with one token. `call` returns (HTTP status, JSON body) and never raises."""

    def __init__(self, url: str, token: str, timeout_s: float = 120):
        self.url, self.token, self.timeout_s = url.rstrip("/"), token, timeout_s

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        req = urllib.request.Request(self.url + path, method=method,
                                     data=json.dumps(body).encode("utf-8") if body is not None else None)
        req.add_header("Authorization", f"Bearer {self.token}")
        if body is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except ValueError:
                return e.code, {"error": f"HTTP {e.code}"}
        except (urllib.error.URLError, OSError, ValueError) as e:
            return 0, {"error": f"the gate at {self.url} did not answer ({type(e).__name__})"}


def _text(body: dict, is_error: bool) -> dict:
    return {"content": [{"type": "text", "text": json.dumps(body, indent=2, default=str)}], "isError": is_error}


def call_tool(client: Client, name: str, args: dict) -> dict:
    if name == "allowed":
        code, body = client.call("GET", "/v1/allowed")
        return _text(body, code != 200)
    if name == "describe":
        database = args.get("database")
        if not isinstance(database, str) or not database:
            return _text({"error": "database is a string"}, True)
        code, body = client.call("POST", "/v1/describe", {"database": database})
        return _text(body, not body.get("ok", False))
    if name == "query":
        database, sql = args.get("database"), args.get("sql")
        if not isinstance(database, str) or not database or not isinstance(sql, str) or not sql.strip():
            return _text({"error": "database and sql are strings"}, True)
        code, body = client.call("POST", "/v1/query", {"database": database, "sql": sql})
        return _text(body, not body.get("ok", False))
    return _text({"error": f"no tool called {name!r}"}, True)


def handle(client: Client, msg: dict) -> dict | None:
    """One JSON-RPC message in, its answer out (None for a notification)."""
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:
        return None

    def ok(result: dict) -> dict:
        return {"jsonrpc": "2.0", "id": mid, "result": result}
    if method == "initialize":
        asked = (msg.get("params") or {}).get("protocolVersion")
        return ok({"protocolVersion": asked if isinstance(asked, str) and asked else PROTOCOL,
                   "capabilities": {"tools": {}},
                   "serverInfo": {"name": "db-server-gate", "version": __version__}})
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": TOOLS})
    if method == "tools/call":
        p = msg.get("params") or {}
        args = p.get("arguments") or {}
        if not isinstance(args, dict):
            args = {}
        return ok(call_tool(client, str(p.get("name", "")), args))
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}


def serve_stdio(client: Client, stdin=None, stdout=None) -> None:
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    for line in stdin:
        if not line.strip():
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            answer = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            answer = handle(client, msg) if isinstance(msg, dict) else \
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}}
        if answer is not None:
            stdout.write(json.dumps(answer) + "\n")
            stdout.flush()


def main_mcp(url: str) -> int:
    token = os.environ.get("DB_SERVER_GATE_TOKEN", "")
    if not token:
        print("set DB_SERVER_GATE_TOKEN to the agent's token", file=sys.stderr)
        return 2
    serve_stdio(Client(url, token))
    return 0
