import json
import threading
import urllib.error
import urllib.request

from db_server_gate import Gate, parse, render
from db_server_gate.cli import main
from db_server_gate.server import serve

from test_check import TOKEN, doc


class FakeCursor:
    def __init__(self, conn):
        self.conn, self.description, self.rowcount, self._rows = conn, None, -1, []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        self.conn.log.append(sql)
        if self.conn.fail and not sql.startswith("SET"):
            raise self.conn.fail
        if sql.lstrip().lower().startswith("select"):
            if "information_schema" in sql:
                self._rows = [("articles", "id", "integer", "NO", None), ("articles", "author_email", "text", "YES", None),
                              ("users", "email", "text", "NO", None), ("scratch_notes", "body", "text", "YES", None)]
            else:
                self.description = [("id",), ("slug",)]
                self._rows = [(i, f"s{i}") for i in range(self.conn.rows)]
            self.rowcount = len(self._rows)
        else:
            self.rowcount = 1

    def fetchmany(self, n):
        return self._rows[:n]

    def fetchall(self):
        return self._rows


class FakeConn:
    def __init__(self, log, rows=3, fail=None):
        self.log, self.rows, self.fail, self.closed = log, rows, fail, False

    def cursor(self):
        return FakeCursor(self)

    def close(self):
        self.closed = True


def gate(tmp_path, rows=3, fail=None, **agent_extra):
    d = doc()
    d["gate"] = {"audit_log": str(tmp_path / "audit.jsonl"), "max_rows": 5}
    d["agents"]["writer"].update(agent_extra)
    log = []
    g = Gate(parse(d), connect=lambda dsn: FakeConn(log, rows, fail), env={"CONTENT_DSN": "postgresql://example"})
    return g, log


def audit(tmp_path):
    return [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]


def test_select_runs_as_the_agent_role_with_a_time_limit(tmp_path):
    g, log = gate(tmp_path)
    out = g.query(TOKEN, "content", "select id, slug from articles")
    assert out["ok"] and out["columns"] == ["id", "slug"] and out["rows"] == [[0, "s0"], [1, "s1"], [2, "s2"]]
    assert log == ["SET statement_timeout = 5000", "SET lock_timeout = 5000", 'SET ROLE "gate_writer"',
                   "select id, slug from articles"]
    assert audit(tmp_path)[-1]["status"] == "done"


def test_rows_are_capped(tmp_path):
    g, _ = gate(tmp_path, rows=50)
    out = g.query(TOKEN, "content", "select id, slug from articles")
    assert len(out["rows"]) == 5 and out["truncated"]


def test_denied_statement_never_reaches_the_database(tmp_path):
    g, log = gate(tmp_path)
    for sql in ("drop table articles", "select * from users", "select id from articles; truncate lists"):
        assert g.query(TOKEN, "content", sql)["status"] == "denied"
    assert g.query("wrong", "content", "select id from articles")["status"] == "denied"
    assert g.query(TOKEN, "other", "select 1")["status"] == "denied"
    assert log == []
    assert [a["status"] for a in audit(tmp_path)] == ["denied"] * 5


def test_alter_on_an_existing_table_runs_as_the_ddl_role(tmp_path):
    g, log = gate(tmp_path)
    assert g.query(TOKEN, "content", "alter table articles add column note text")["ok"]
    assert 'SET ROLE "gate_ddl"' in log
    log.clear()
    assert g.query(TOKEN, "content", "create table scratch_x (id int)")["ok"]
    assert 'SET ROLE "gate_writer"' in log


def test_database_errors_show_the_main_message_only(tmp_path):
    class Boom(Exception):
        sqlstate = "23514"

        class diag:
            message_primary = 'new row violates check constraint "c"'
            message_detail = "Failing row contains (1, secret@example.com)."

    g, _ = gate(tmp_path, fail=Boom())
    out = g.query(TOKEN, "content", "insert into articles (slug) values ('a')")
    assert out["status"] == "error" and "check constraint" in out["reason"]
    assert "secret@example.com" not in json.dumps(out) + json.dumps(audit(tmp_path))


def test_daily_limit_counts_changes_not_reads(tmp_path):
    g, _ = gate(tmp_path, daily_limit=2)
    assert g.query(TOKEN, "content", "select id from articles")["ok"]
    assert g.query(TOKEN, "content", "insert into lists default values")["ok"]
    assert g.query(TOKEN, "content", "insert into lists default values")["ok"]
    assert g.query(TOKEN, "content", "insert into lists default values")["status"] == "limit"
    assert g.query(TOKEN, "content", "select id from articles")["ok"]
    again, _ = gate(tmp_path, daily_limit=2)
    assert again.query(TOKEN, "content", "insert into lists default values")["status"] == "limit"


def test_describe_shows_structure_of_granted_tables_only(tmp_path):
    g, _ = gate(tmp_path)
    out = g.describe(TOKEN, "content")
    assert set(out["structure"]) == {"articles", "scratch_notes"}
    cols = {c["column"]: c for c in out["structure"]["articles"]}
    assert cols["id"]["readable"] and not cols["author_email"]["readable"]
    assert g.describe("wrong", "content")["status"] == "denied"


def test_missing_connection_setting_is_an_error_without_the_dsn(tmp_path):
    d = doc()
    d["gate"] = {"audit_log": str(tmp_path / "audit.jsonl")}
    g = Gate(parse(d), connect=lambda dsn: 1 / 0, env={})
    out = g.query(TOKEN, "content", "select id from articles")
    assert out["status"] == "error" and "CONTENT_DSN" in out["reason"]


def test_rendered_grants(tmp_path):
    d = doc(delete=["lists"])
    sql = render(parse(d), "content")
    assert 'GRANT SELECT ("body", "id", "slug", "title"), REFERENCES ("body", "id", "slug", "title") ON "public"."articles" TO "gate_writer";' in sql
    assert 'GRANT SELECT, REFERENCES ON "public"."lists" TO "gate_writer";' in sql
    assert 'GRANT UPDATE ("body", "title") ON "public"."articles" TO "gate_writer";' in sql
    assert 'GRANT DELETE ON "public"."lists" TO "gate_writer";' in sql
    assert 'GRANT USAGE, CREATE ON SCHEMA "public" TO "gate_writer";' in sql
    assert "ARRAY['gate_writer', 'gate_ddl']" in sql
    assert "ON sql_drop" in sql and "ON table_rewrite" in sql and "'CREATE FUNCTION'" in sql
    assert "users" not in sql and "TRUNCATE" not in sql.upper().replace("-- ", "")


def test_cli(tmp_path, capsys):
    import hashlib
    path = tmp_path / "policy.toml"
    path.write_text(f'''
[databases.content]
dsn_env = "CONTENT_DSN"
[agents.writer]
token_sha256 = "{hashlib.sha256(TOKEN.encode()).hexdigest()}"
[agents.writer.databases.content]
role = "gate_writer"
select = {{ articles = ["id", "slug"] }}
insert = ["articles"]
''', encoding="utf-8")
    assert main(["check", str(path)]) == 0 and "read    articles: id, slug" in capsys.readouterr().out
    assert main(["explain", str(path), "writer", "content", "select id from articles"]) == 0
    assert "allowed: select" in capsys.readouterr().out
    assert main(["explain", str(path), "writer", "content", "drop table articles"]) == 1
    assert "denied" in capsys.readouterr().out
    assert main(["grants", str(path), "content"]) == 0 and "CREATE EVENT TRIGGER" in capsys.readouterr().out


def test_http_api(tmp_path):
    g, log = gate(tmp_path)
    httpd = serve(g, "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"

    def call(method, path, token=None, body=None):
        req = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None)
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    try:
        assert call("GET", "/healthz") == (200, {"ok": True})
        assert call("GET", "/v1/allowed")[0] == 401
        assert "content" in call("GET", "/v1/allowed", TOKEN)[1]["allowed"]
        code, out = call("POST", "/v1/query", TOKEN, {"database": "content", "sql": "select id, slug from articles"})
        assert code == 200 and out["rows"]
        assert call("POST", "/v1/query", TOKEN, {"database": "content", "sql": "drop table articles"})[0] == 403
        assert call("POST", "/v1/query", "wrong", {"database": "content", "sql": "select 1"})[0] == 401
        assert call("POST", "/v1/describe", TOKEN, {"database": "content"})[0] == 200
        assert call("POST", "/v1/query", TOKEN, {"database": "content"})[0] == 400
        assert call("POST", "/v1/exec", TOKEN, {"sql": "select 1"})[0] == 404
    finally:
        httpd.shutdown()
