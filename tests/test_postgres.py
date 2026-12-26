"""Against a real PostgreSQL: the rendered roles, grants and guards, and the gate end to end.

Runs only when DB_SERVER_GATE_TEST_DSN names a superuser connection to a database made for this test, for example

    docker run --rm -d -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:18
    DB_SERVER_GATE_TEST_DSN=postgresql://postgres:test@127.0.0.1:55432/postgres pytest tests/test_postgres.py
"""
import os

import pytest

from db_server_gate import Gate, parse, render

from test_check import TOKEN, doc

DSN = os.environ.get("DB_SERVER_GATE_TEST_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="DB_SERVER_GATE_TEST_DSN is not set")


@pytest.fixture(scope="module")
def gate(tmp_path_factory):
    import psycopg
    d = doc(delete=["lists"])
    d["gate"] = {"audit_log": str(tmp_path_factory.mktemp("audit") / "audit.jsonl")}
    policy = parse(d)
    with psycopg.connect(DSN, autocommit=True) as conn:
        conn.execute("DROP EVENT TRIGGER IF EXISTS db_server_gate_no_drop")
        conn.execute("DROP EVENT TRIGGER IF EXISTS db_server_gate_no_rewrite")
        conn.execute("DROP EVENT TRIGGER IF EXISTS db_server_gate_no_code")
        conn.execute("DROP TABLE IF EXISTS scratch_notes, lists, articles, users CASCADE")
        conn.execute("CREATE TABLE users (id serial primary key, email text)")
        conn.execute("CREATE TABLE articles (id serial primary key, slug text unique, title text, body text, "
                     "author_email text)")
        conn.execute("CREATE TABLE lists (id serial primary key, article_id int, name text, kind text)")
        conn.execute("INSERT INTO users (email) VALUES ('secret@example.com')")
        conn.execute("INSERT INTO articles (slug, title, author_email) VALUES ('first', 'First', 'secret@example.com')")
        conn.execute(render(policy, "content"))
        # the operator's one-time step from the rendered comments: the ddl role gets the tables' owner
        conn.execute("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_owner') THEN "
                     "CREATE ROLE app_owner NOLOGIN; END IF; END $$")
        conn.execute("GRANT USAGE, CREATE ON SCHEMA public TO app_owner")
        for table in ("users", "articles", "lists"):
            conn.execute(f"ALTER TABLE {table} OWNER TO app_owner")
        conn.execute("GRANT app_owner TO gate_ddl")
    return Gate(policy, env={"CONTENT_DSN": DSN})


def q(gate, sql):
    return gate.query(TOKEN, "content", sql)


def as_role(role, sql):
    """Straight to the database as a gated role, past the checker: what the second and third locks stop."""
    import psycopg
    with psycopg.connect(DSN, autocommit=True) as conn:
        conn.execute(f'SET ROLE "{role}"')
        try:
            conn.execute(sql)
        except psycopg.Error as e:
            return e.sqlstate
    return "ok"


def test_allowed_work_runs(gate):
    assert q(gate, "select id, slug, title from articles")["rows"] == [[1, "first", "First"]]
    out = q(gate, "insert into articles (slug, title) values ('second', 'Second') returning id")
    assert out["ok"] and out["rows"] == [[2]]
    assert q(gate, "update articles set title = 'Second!' where slug = 'second'")["rowcount"] == 1
    assert q(gate, "create table scratch_notes (id bigserial primary key, article_id int references articles (id), "
                   "body text not null)")["ok"]
    assert q(gate, "insert into scratch_notes (article_id, body) values (1, 'note')")["ok"]
    assert q(gate, "select body from scratch_notes")["rows"] == [["note"]]
    assert q(gate, "alter table articles add column note text")["ok"]
    assert q(gate, "create index articles_title_i on articles (title)")["ok"]
    assert "articles" in gate.describe(TOKEN, "content")["structure"]


def test_the_checker_refuses(gate):
    for sql in ("select * from users", "select author_email from articles", "drop table scratch_notes",
                "truncate articles", "alter table articles drop column title", "delete from articles where id = 1"):
        assert q(gate, sql)["status"] == "denied", sql


def test_the_database_refuses_even_without_the_checker(gate):
    denied = "42501"   # insufficient_privilege
    assert as_role("gate_writer", "SELECT * FROM users") == denied
    assert as_role("gate_writer", "SELECT author_email FROM articles") == denied
    assert as_role("gate_writer", "SELECT * FROM articles") == denied
    assert as_role("gate_writer", "UPDATE articles SET slug = 'x' WHERE id = 1") == denied
    assert as_role("gate_writer", "DELETE FROM articles WHERE id = 1") == denied
    assert as_role("gate_writer", "TRUNCATE articles") == denied
    assert as_role("gate_writer", "DROP TABLE articles") == denied
    assert as_role("gate_writer", "DROP TABLE scratch_notes") == denied           # its own table: the event trigger
    assert as_role("gate_writer", "ALTER TABLE scratch_notes DROP COLUMN body") == denied
    assert as_role("gate_writer", "ALTER TABLE scratch_notes ALTER COLUMN body TYPE int USING 1") == denied
    assert as_role("gate_writer", "CREATE VIEW scratch_v AS SELECT 1") == denied
    assert as_role("gate_writer", "CREATE FUNCTION scratch_f() RETURNS int LANGUAGE sql AS 'select 1'") == denied
    assert as_role("gate_writer", "GRANT SELECT ON scratch_notes TO public") == denied
    assert as_role("gate_ddl", "DROP TABLE articles CASCADE") == denied
    assert as_role("gate_ddl", "DROP TABLE lists") == denied
    assert as_role("gate_writer", "SELECT id, slug FROM articles") == "ok"


def test_an_admin_can_still_drop(gate):
    import psycopg
    with psycopg.connect(DSN, autocommit=True) as conn:
        conn.execute("CREATE TABLE admin_tmp (id int)")
        conn.execute("DROP TABLE admin_tmp")


def test_error_detail_with_row_data_is_not_returned(gate):
    out = q(gate, "insert into articles (slug) values ('first')")
    assert out["status"] == "error" and "23505" in out["reason"] and "first" not in out["reason"]


def tight_gate(tmp_path, **settings):
    d = doc(delete=["lists"])
    d["gate"] = {"audit_log": str(tmp_path / "audit.jsonl"), **settings}
    return Gate(parse(d), env={"CONTENT_DSN": DSN})


def test_the_row_cap_holds_on_a_real_result(gate, tmp_path):
    for name in ("a", "b", "c", "d"):
        assert q(gate, f"insert into lists (article_id, name, kind) values (1, '{name}', 'cap')")["ok"]
    out = tight_gate(tmp_path, max_rows=2).query(TOKEN, "content", "select name from lists where kind = 'cap'")
    assert out["ok"] and len(out["rows"]) == 2 and out["truncated"] is True
    out = tight_gate(tmp_path, max_rows=4).query(TOKEN, "content", "select name from lists where kind = 'cap'")
    assert len(out["rows"]) == 4 and out["truncated"] is False


def test_a_held_lock_ends_at_the_time_limit(gate, tmp_path):
    import time
    import psycopg
    tight = tight_gate(tmp_path, statement_timeout_ms=300)
    with psycopg.connect(DSN) as holder:
        holder.execute("LOCK TABLE articles IN ACCESS EXCLUSIVE MODE")
        started = time.monotonic()
        out = tight.query(TOKEN, "content", "select id from articles")
        waited = time.monotonic() - started
        holder.rollback()
    # the two limits are equal, so either one may end the wait: statement timeout or lock not available
    assert out["status"] == "error" and ("57014" in out["reason"] or "55P03" in out["reason"]), out
    assert waited < 3, waited
    assert tight.query(TOKEN, "content", "select id from articles where id = 1")["rows"] == [[1]]


def test_the_audit_has_every_call_and_no_row_data(gate, tmp_path):
    import json
    audited = tight_gate(tmp_path)
    audited.query(TOKEN, "content", "select id, slug from articles where id = 1")
    audited.query(TOKEN, "content", "select email from users")
    audited.query(TOKEN, "content", "insert into lists (article_id, name, kind) values (1, 'audited', 'audit')")
    rows = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [(r["kind"], r["status"], r["counted"]) for r in rows] == [
        ("select", "done", False), ("", "denied", False), ("insert", "done", True)]
    assert rows[2]["rowcount"] == 1
    text = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert "secret@example.com" not in text and '"first"' not in text


def test_through_a_login_with_no_rights_of_its_own(gate, tmp_path):
    """The deployment shape: the gate's login is NOINHERIT with no grants and reaches its rights only by SET ROLE.
    Describe used to read information_schema, which shows such a login nothing, so it came back empty."""
    import psycopg
    with psycopg.connect(DSN, autocommit=True) as conn:
        conn.execute("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'gate_test_login') THEN "
                     "CREATE ROLE gate_test_login NOLOGIN NOINHERIT; END IF; END $$")
        conn.execute("GRANT gate_writer, gate_ddl TO gate_test_login")

    def as_login(dsn):
        c = psycopg.connect(dsn, autocommit=True)
        c.execute("SET SESSION AUTHORIZATION gate_test_login")
        return c

    d = doc(delete=["lists"])
    d["gate"] = {"audit_log": str(tmp_path / "audit.jsonl")}
    g = Gate(parse(d), connect=as_login, env={"CONTENT_DSN": DSN})
    out = g.describe(TOKEN, "content")
    assert out["ok"] and "articles" in out["structure"] and "users" not in out["structure"]
    cols = {c["column"]: c for c in out["structure"]["articles"]}
    assert cols["slug"]["readable"] and not cols["author_email"]["readable"]   # hidden columns: names only
    assert cols["id"]["nullable"] is False and "nextval" in (cols["id"]["default"] or "")
    assert g.query(TOKEN, "content", "select slug from articles where id = 1")["rows"] == [["first"]]
    assert g.query(TOKEN, "content", "select author_email from articles")["status"] == "denied"
