"""Writes the SQL that makes PostgreSQL enforce the policy too: roles, grants, and event triggers that stop drops.

The gate's checker is the first lock. This is the second and third: even a statement that slipped past the checker
runs as a role that has only these grants, in a database whose event triggers refuse drops by gated roles.
Review the output, then run it as a superuser (event triggers need one).
"""
from __future__ import annotations

from .policy import ALL, Policy

BLOCKED_TAGS = ["CREATE FUNCTION", "CREATE PROCEDURE", "CREATE TRIGGER", "CREATE RULE", "CREATE VIEW",
                "CREATE MATERIALIZED VIEW", "CREATE TABLE AS", "SELECT INTO", "CREATE EXTENSION", "CREATE SCHEMA",
                "CREATE FOREIGN TABLE", "CREATE SERVER", "CREATE POLICY", "ALTER POLICY", "GRANT", "REVOKE",
                "ALTER DEFAULT PRIVILEGES", "CREATE TYPE", "CREATE DOMAIN", "CREATE SEQUENCE", "ALTER SEQUENCE",
                "CREATE PUBLICATION", "CREATE SUBSCRIPTION", "SECURITY LABEL"]


def q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def lit(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def render(policy: Policy, database: str) -> str:
    db = policy.databases[database]
    schema = q(db.schema)
    out = [f"-- db-server-gate: roles, grants and guards for database {database!r}, schema {db.schema!r}.",
           "-- Generated from the policy. Review it, then run it as a superuser in that database.",
           "-- Safe to run again after the policy changes: grants are taken away first, then given.", ""]
    gated = []

    def role(name: str, extra: str = "") -> None:
        out.append(f"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = {lit(name)}) THEN "
                   f"CREATE ROLE {q(name)} NOLOGIN{extra}; END IF; END $$;")
        if name not in gated:
            gated.append(name)

    for agent in policy.agents.values():
        g = agent.grants.get(database)
        if g is None:
            continue
        r = q(g.role)
        out.append(f"-- agent {agent.name}")
        role(g.role)
        out.append(f"REVOKE ALL ON ALL TABLES IN SCHEMA {schema} FROM {r};")
        out.append(f"REVOKE ALL ON SCHEMA {schema} FROM {r};")
        out.append(f"GRANT USAGE{', CREATE' if g.create_table else ''} ON SCHEMA {schema} TO {r};")
        for table, cols in sorted(g.select.items()):
            if cols == ALL:
                out.append(f"GRANT SELECT, REFERENCES ON {schema}.{q(table)} TO {r};")
            else:
                c = ", ".join(q(x) for x in sorted(cols))
                out.append(f"GRANT SELECT ({c}), REFERENCES ({c}) ON {schema}.{q(table)} TO {r};")
        for table in sorted(g.insert):
            out.append(f"GRANT INSERT ON {schema}.{q(table)} TO {r};")
        for table, cols in sorted(g.update.items()):
            c = "" if cols == ALL else " (" + ", ".join(q(x) for x in sorted(cols)) + ")"
            out.append(f"GRANT UPDATE{c} ON {schema}.{q(table)} TO {r};")
        for table in sorted(g.delete):
            out.append(f"GRANT DELETE ON {schema}.{q(table)} TO {r};")
        if g.insert:
            out.append(f"GRANT USAGE ON ALL SEQUENCES IN SCHEMA {schema} TO {r};   -- serial and identity columns")
        if g.create_table:
            out.append(f"-- {agent.name} may create tables named like {g.create_table.pattern} and owns them. "
                       "No existing table should match that pattern.")
        out.append("")
    if db.ddl_role:
        out.append("-- the role that runs checked ALTER TABLE ... ADD and CREATE INDEX on existing tables")
        role(db.ddl_role)
        out.append(f"-- Give it the tables' owner once, for example:  GRANT <owner_role> TO {q(db.ddl_role)};")
        out.append("")
    names = ", ".join(lit(n) for n in gated) or "''"
    tags = ", ".join(lit(t) for t in BLOCKED_TAGS)
    out += [
        "-- guards: gated roles can never drop anything, rewrite a table, or create code, views or grants",
        "CREATE OR REPLACE FUNCTION db_server_gate_guard() RETURNS event_trigger LANGUAGE plpgsql AS $$",
        "BEGIN",
        f"  IF current_user = ANY (ARRAY[{names}]) THEN",
        "    RAISE EXCEPTION 'db-server-gate: % is not allowed for this role', tg_tag USING ERRCODE = '42501';",
        "  END IF;",
        "END $$;",
        "DROP EVENT TRIGGER IF EXISTS db_server_gate_no_drop;",
        "CREATE EVENT TRIGGER db_server_gate_no_drop ON sql_drop EXECUTE FUNCTION db_server_gate_guard();",
        "DROP EVENT TRIGGER IF EXISTS db_server_gate_no_rewrite;",
        "CREATE EVENT TRIGGER db_server_gate_no_rewrite ON table_rewrite EXECUTE FUNCTION db_server_gate_guard();",
        "DROP EVENT TRIGGER IF EXISTS db_server_gate_no_code;",
        f"CREATE EVENT TRIGGER db_server_gate_no_code ON ddl_command_start WHEN TAG IN ({tags})",
        "  EXECUTE FUNCTION db_server_gate_guard();",
        "",
        "-- The gate's own login must be able to switch to the roles above, for example:",
    ]
    for n in gated:
        out.append(f"--   GRANT {q(n)} TO <gate_login>;")
    return "\n".join(out) + "\n"
