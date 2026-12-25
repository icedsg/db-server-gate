# db-server-gate

**Let AI agents work in your PostgreSQL database: read what is public, add rows, add columns. Never drop, never
see what they should not.**

Giving an agent a database login is all or nothing. A read-only user cannot do the work; a normal user can
`DROP TABLE`, read the `users` table, or be talked into both by a prompt injection.

db-server-gate sits between the agent and PostgreSQL. You write a short policy file: which tables and columns an
agent may **read**, where it may **insert** and **update**, what it may **create** and **add**. The agent sends one
SQL statement at a time; the gate parses it with PostgreSQL's own parser and refuses anything outside the policy.
**Everything not written down is denied.**

```
agent ──"select id, slug from articles"──▶ db-server-gate ──▶ PostgreSQL
                                            │ 1. checker: statement kind, tables, columns, functions
                                            │ 2. runs as a role that has only the same grants
                                            │ 3. event triggers refuse drops by gated roles
                                            └▶ audit log (every statement, denied ones too)
```

**Three locks, not one.** A SQL filter alone is a single point of failure. The gate also generates the database
side from the same policy, so PostgreSQL enforces it again:

1. **The checker** walks the whole parse tree. A node type or option it does not know is refused, so new syntax
   is denied until someone allows it on purpose. No text matching.
2. **A database role per agent** with exactly the policy's grants, column by column. A statement that somehow got
   past the checker still cannot read `users`.
3. **Event triggers** that stop gated roles from dropping anything (tables they created included), rewriting a
   table, or creating functions, views, triggers or grants.

The server half of the same idea is [app-server-gate](https://github.com/icedsg/app-server-gate): named deploy and
restart actions with no shell.

## What an agent can and cannot send

| Allowed when the policy says so | Always refused |
|---|---|
| `SELECT` of listed tables and columns: joins, subqueries, `UNION`, grouping, a short list of safe functions | Any table or column not listed; `SELECT *` on a table with hidden columns; whole-row tricks (`SELECT t FROM t`, `to_jsonb(t)`) |
| `INSERT ... VALUES`, `ON CONFLICT DO NOTHING`, `RETURNING` readable columns | `INSERT ... SELECT`, `COPY`, `ON CONFLICT DO UPDATE` |
| `UPDATE` of listed columns, with a `WHERE` | `UPDATE` without `WHERE`; a `WHERE` or `SET` that touches a hidden column (it would leak through row counts) |
| `DELETE` with a `WHERE` (off by default) | `TRUNCATE` |
| `CREATE TABLE` with a name prefix you choose; the agent owns those tables | `DROP` of anything, `CREATE TABLE AS`, temp tables, `INHERITS`, `LIKE` |
| `ALTER TABLE ... ADD COLUMN / ADD CONSTRAINT` | `DROP COLUMN`, type changes, renames, owner changes, row-level-security switches |
| `CREATE INDEX` | Functions, views, triggers, extensions, `DO` blocks, `SET`/`RESET`, transactions, `EXPLAIN`, `GRANT`, CTEs, window functions, `FOR UPDATE`, `LATERAL`, other schemas and catalogs (`pg_catalog`, `information_schema`), more than one statement per call |

Plus, for every statement: a time limit enforced by PostgreSQL, a cap on returned rows, and a daily limit on
changing statements per agent. Error messages return PostgreSQL's main message and code only, never the `DETAIL`
line (it can quote whole rows, hidden columns included).

## Install

```bash
pip install git+https://github.com/icedsg/db-server-gate
```

Needs Python 3.11+ and PostgreSQL 13+ (event triggers; tested on 18).

## Quick start

**1. Write a policy.** Start from [examples/policy.toml](examples/policy.toml):

```toml
[databases.content]
dsn_env = "CONTENT_DSN"            # the connection string stays in the environment, never in the policy
ddl_role = "gate_ddl"

[agents.writer]
token_sha256 = "…"                 # from: db-server-gate token
daily_limit = 200

[agents.writer.databases.content]
role = "gate_writer"
select = { articles = ["id", "slug", "title", "body"], lists = ["*"] }
insert = ["articles", "lists"]
update = { articles = ["title", "body"] }
create_table = "^scratch_[a-z0-9_]+$"
alter_add = ["articles"]
create_index = ["articles"]
```

**2. Try statements against it** (nothing is run):

```console
$ db-server-gate explain policy.toml writer content "select id, slug from articles where slug like 'a%'"
allowed: select on articles, run as role gate_writer

$ db-server-gate explain policy.toml writer content "select author_email from articles"
denied: reading column 'author_email' of 'articles' is not allowed

$ db-server-gate explain policy.toml writer content "drop table articles"
denied: Drop statements are not allowed
```

**3. Make the database enforce the same policy.** Review the generated SQL, then run it as a superuser:

```bash
db-server-gate grants policy.toml content > gate.sql      # roles, column grants, event triggers
psql "$ADMIN_DSN" -f gate.sql
```

Two one-time steps the output reminds you of: let the gate's own login switch to the gated roles
(`GRANT gate_writer, gate_ddl TO gate_login`), and give the DDL role the tables' owner
(`GRANT app_owner TO gate_ddl`). Run `grants` again whenever the policy changes.

**4. Serve it** and give the agent its token:

```bash
CONTENT_DSN=postgresql://gate_login:…@db.internal/content db-server-gate serve policy.toml --port 8792
```

```bash
curl -s http://127.0.0.1:8792/v1/allowed  -H "Authorization: Bearer $TOKEN"
curl -s http://127.0.0.1:8792/v1/describe -H "Authorization: Bearer $TOKEN" -d '{"database": "content"}'
curl -s http://127.0.0.1:8792/v1/query    -H "Authorization: Bearer $TOKEN" \
     -d '{"database": "content", "sql": "select id, slug from articles order by id desc limit 5"}'
```

```json
{"status": "done", "ok": true, "kind": "select", "columns": ["id", "slug"], "rows": [[2, "second"], [1, "first"]],
 "rowcount": 2, "truncated": false}
```

`/v1/describe` returns the structure of the tables in the agent's grant (columns, types, defaults, and which
columns it may read). It never returns rows.

## Use it from an MCP client

If the agent's client speaks the Model Context Protocol, give it the gate as three tools instead of curl calls:
`allowed` (what its token may do), `describe` (table structure, never rows) and `query` (one statement).
`db-server-gate mcp` is a small stdio server that calls a running gate's HTTP API; it never loads a policy or opens
a database connection itself, so the agent's machine holds no policy, connection string or audit log. Add it to
the client's MCP settings (see [examples/mcp.json](examples/mcp.json)):

```json
{
  "mcpServers": {
    "db-server-gate": {
      "command": "db-server-gate",
      "args": ["mcp", "--url", "http://10.0.0.5:8792"],
      "env": { "DB_SERVER_GATE_TOKEN": "the agent's token" }
    }
  }
}
```

A refused or failed statement comes back as a tool error with the gate's result as its text, so the agent sees
the reason (`denied: reading column 'author_email' of 'articles' is not allowed`) and can write a better one.

More example policies: [examples/read-only.toml](examples/read-only.toml) (a reporting agent that reads chosen
columns only, and one that reads through its own login) and [examples/collector.toml](examples/collector.toml)
(an agent that inserts what it finds, fixes text and status with a `WHERE`, keeps its own scratch tables and never
deletes).

## The policy file

One TOML file. Unknown keys are an error, so a typo never silently widens anything.

| Table | Key | Meaning |
|---|---|---|
| `[gate]` | `audit_log` | JSON-lines audit log (default `audit.jsonl` beside the policy) |
| | `statement_timeout_ms` | Per statement, set in the session (default 5000) |
| | `max_rows` | Rows returned per `SELECT` (default 500); the result says `truncated` |
| | `max_statement_chars` | Longest statement accepted (default 20000) |
| `[databases.NAME]` | `dsn_env` | Environment variable that holds the gate's connection string |
| | `schema` | The one schema agents work in (default `public`) |
| | `ddl_role` | Role that runs checked `ALTER TABLE ... ADD` and `CREATE INDEX` on tables the agent does not own |
| `[agents.NAME]` | `token_sha256` | SHA-256 of the agent's token |
| | `daily_limit` | Changing statements per UTC day (0 = no limit) |
| `[agents.NAME.databases.DB]` | `role` | The database role that carries this grant (required) |
| | `select` | `{ table = ["col", …] }` or `["*"]` for every column |
| | `insert` | Tables it may insert into |
| | `update` | `{ table = ["col", …] }`: columns it may set |
| | `delete` | Tables it may delete from (none by default) |
| | `where_required` | `UPDATE` and `DELETE` need a `WHERE` (default true) |
| | `create_table` | Pattern for names of tables it may create. It owns them: full read and write there, still no drop |
| | `alter_add`, `create_index` | Existing tables it may add columns, constraints and indexes to |
| | `functions` | Extra function names on top of the built-in safe list |

## What it protects against, and what it does not

**It does:**
- keep an agent (or its stolen token, or its injected prompt) inside the tables, columns and statement kinds you
  listed, at the gate and again in the database;
- close the quiet leaks: filtering, sorting or grouping by a hidden column; constraints and indexes on hidden
  columns (their failure would reveal data); foreign keys to hidden tables; error details that quote rows;
- make drops impossible for gated roles, including on the tables they created;
- record every statement with its agent, tables, outcome and row count.

**It does not:**
- decide what is public. `select = { users = ["*"] }` exposes users because you said so.
- stop an agent from writing wrong or junk rows into tables it may write. Keep backups; use `daily_limit`.
- stop slow but legal queries beyond the time limit you set.
- hide table and column **names** of granted tables: `/v1/describe` shows structure so agents can write inserts.
- protect a `create_table` pattern that matches tables you already have. Give agents their own prefix.
- stop `TRUNCATE` on the agent's own tables at the database level (PostgreSQL has no event for it); the checker
  refuses it for every table.
- speak TLS or protect the machine it runs on. Bind it to localhost or a private network, and keep the connection
  string and audit log out of the agents' reach.

A limit worth knowing: PostgreSQL lets only a table's owner alter it, so checked `ALTER TABLE ... ADD` and
`CREATE INDEX` on existing tables run as `ddl_role`, which holds the owner's rights. For those two statement kinds
the checker and the event triggers are the locks; leave `alter_add` and `create_index` empty if you want every
statement to run under the agent's own narrow role.

## Use it from Python

```python
from db_server_gate import Gate, check, load, render

policy = load("policy.toml")
print(render(policy, "content"))                       # the SQL for the database side
gate = Gate(policy)
result = gate.query(token, "content", "select id, slug from articles")
```

## Develop

```bash
git clone https://github.com/icedsg/db-server-gate && cd db-server-gate
pip install -e ".[dev]" && pytest
```

The checker tests are a long list of statements that must pass and a longer one that must not; others cover the
gate, the HTTP API, the MCP server and every example policy. To run the
integration tests against a real PostgreSQL:

```bash
docker run --rm -d -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:18
DB_SERVER_GATE_TEST_DSN=postgresql://postgres:test@127.0.0.1:55432/postgres pytest
```

Found a statement that gets through and should not? Please open an issue with the statement and the policy.

## License

MIT
