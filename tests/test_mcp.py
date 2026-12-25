import hashlib
import io
import json
import re
import threading
from pathlib import Path

import pytest

from db_server_gate import load, render
from db_server_gate.cli import main
from db_server_gate.mcp import Client, serve_stdio
from db_server_gate.server import serve

from test_check import TOKEN
from test_gate import audit, gate

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


@pytest.fixture
def gate_url(tmp_path):
    g, log = gate(tmp_path)
    httpd = serve(g, "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", log, tmp_path
    httpd.shutdown()


def talk(client, *messages):
    out = io.StringIO()
    serve_stdio(client, io.StringIO("".join(m if isinstance(m, str) else json.dumps(m) + "\n" for m in messages)), out)
    return [json.loads(x) for x in out.getvalue().splitlines()]


def tool(n, name, **arguments):
    return {"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {"name": name, "arguments": arguments}}


def result_body(answer):
    return json.loads(answer["result"]["content"][0]["text"])


def statements(log):
    return [s for s in log if not s.startswith("SET")]


def test_mcp_handshake_and_tool_list(gate_url):
    url, log, _ = gate_url
    answers = talk(Client(url, TOKEN),
                   {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                   {"jsonrpc": "2.0", "method": "notifications/initialized"},
                   {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                   {"jsonrpc": "2.0", "id": 3, "method": "ping"},
                   {"jsonrpc": "2.0", "id": 4, "method": "sql/exec"})
    assert [a["id"] for a in answers] == [1, 2, 3, 4]          # the notification gets no answer
    assert answers[0]["result"]["serverInfo"]["name"] == "db-server-gate"
    assert answers[0]["result"]["capabilities"] == {"tools": {}}
    assert [t["name"] for t in answers[1]["result"]["tools"]] == ["allowed", "describe", "query"]
    assert answers[2]["result"] == {}
    assert answers[3]["error"]["code"] == -32601
    assert not log


def test_mcp_tools_go_through_the_gate(gate_url):
    url, log, tmp_path = gate_url
    answers = talk(Client(url, TOKEN),
                   tool(1, "allowed"),
                   tool(2, "query", database="content", sql="select id, slug from articles"),
                   tool(3, "describe", database="content"),
                   tool(4, "query", database="content", sql="drop table articles"),
                   tool(5, "query", database="content", sql="select id from articles; delete from articles"),
                   tool(6, "query", database="content", sql="select email from users"),
                   tool(7, "query", database="other", sql="select 1"),
                   tool(8, "query", database="content"),
                   tool(9, "describe"),
                   tool(10, "nope"))
    allowed = result_body(answers[0])["allowed"]
    assert list(allowed) == ["content"] and allowed["content"]["insert"] == ["articles", "lists"]
    assert not answers[0]["result"]["isError"]
    done = result_body(answers[1])
    assert done["status"] == "done" and done["rows"] == [[0, "s0"], [1, "s1"], [2, "s2"]]
    assert not answers[1]["result"]["isError"]
    described = result_body(answers[2])
    assert not answers[2]["result"]["isError"] and "users" not in described["structure"]
    for a in answers[3:7]:
        assert result_body(a)["status"] == "denied" and a["result"]["isError"]
    assert all(a["result"]["isError"] for a in answers[7:])
    assert statements(log) == ["select id, slug from articles",
                               "SELECT table_name, column_name, data_type, is_nullable, column_default "
                               "FROM information_schema.columns WHERE table_schema = %s "
                               "ORDER BY table_name, ordinal_position"]
    assert [a["status"] for a in audit(tmp_path)].count("denied") == 4   # malformed calls never reach the gate


def test_mcp_with_a_wrong_token_or_no_gate(gate_url):
    url, log, _ = gate_url
    a = talk(Client(url, "wrong"), tool(1, "allowed"), tool(2, "query", database="content", sql="select 1"),
             tool(3, "describe", database="content"))
    assert a[0]["result"]["isError"] and result_body(a[0]) == {"error": "unknown token"}
    assert a[1]["result"]["isError"] and a[2]["result"]["isError"]
    gone = talk(Client("http://127.0.0.1:9", TOKEN, timeout_s=2), tool(1, "allowed"))
    assert gone[0]["result"]["isError"] and "did not answer" in result_body(gone[0])["error"]
    assert talk(Client(url, TOKEN), "not json\n")[0]["error"]["code"] == -32700
    assert talk(Client(url, TOKEN), "[1, 2]\n")[0]["error"]["code"] == -32600
    assert not log


def test_mcp_needs_a_token(monkeypatch, capsys):
    monkeypatch.delenv("DB_SERVER_GATE_TOKEN", raising=False)
    assert main(["mcp", "--url", "http://127.0.0.1:9"]) == 2
    assert "DB_SERVER_GATE_TOKEN" in capsys.readouterr().err


@pytest.mark.parametrize("path", sorted(EXAMPLES.glob("*.toml")), ids=lambda p: p.name)
def test_every_example_policy_loads_and_renders(path):
    policy = load(str(path))
    assert policy.agents and policy.databases
    for name in policy.databases:
        sql = render(policy, name)
        for agent in policy.agents.values():
            if name in agent.grants:
                assert agent.grants[name].role in sql
    # a commented "this example hash is the token X" line must be true
    for token in re.findall(r'the token "([^"]+)"', path.read_text(encoding="utf-8")):
        digest = hashlib.sha256(token.encode()).hexdigest()
        assert any(a.token_sha256 == digest for a in policy.agents.values()), token


def test_example_mcp_config_is_json():
    server = json.loads((EXAMPLES / "mcp.json").read_text())["mcpServers"]["db-server-gate"]
    assert server["args"][0] == "mcp" and "DB_SERVER_GATE_TOKEN" in server["env"]
