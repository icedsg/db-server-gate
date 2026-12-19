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
