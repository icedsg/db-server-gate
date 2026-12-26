"""The gate: takes one SQL statement from an agent, checks it against the grant, runs it as the agent's database
role with a time limit and a row cap, and writes the audit."""
from __future__ import annotations

import datetime as dt
import json
import os
import threading
import time
import uuid
from pathlib import Path

from .check import CHANGE, DDL, Denied, check
from .policy import ALL, Agent, Grant, Policy


# Table structure from the catalog, not information_schema: information_schema lists only the columns the connecting
# role holds privileges on, and the gate's own login is meant to hold none (it reaches its rights by SET ROLE), so a
# describe through such a login came back empty. pg_catalog shows structure to every role; rows are never read.
DESCRIBE_SQL = ("SELECT c.relname, a.attname, format_type(a.atttypid, a.atttypmod), "
                "CASE WHEN a.attnotnull THEN 'NO' ELSE 'YES' END, pg_get_expr(d.adbin, d.adrelid) "
                "FROM pg_catalog.pg_attribute a "
                "JOIN pg_catalog.pg_class c ON c.oid = a.attrelid "
                "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                "LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum "
                "WHERE n.nspname = %s AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND a.attnum > 0 "
                "AND NOT a.attisdropped ORDER BY c.relname, a.attnum")


def _connect(dsn: str):
    import psycopg
    return psycopg.connect(dsn, autocommit=True)


def _ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


class Gate:
    def __init__(self, policy: Policy, connect=_connect, clock=time.time, env=None):
        self.policy, self.connect, self.clock = policy, connect, clock
        self.env = os.environ if env is None else env
        self._audit_lock, self._count_lock = threading.Lock(), threading.Lock()
        self._counts = self._counts_from_audit()

    # --- entry points --------------------------------------------------------------------------------------------------
    def query(self, token: str, database: str, sql: str) -> dict:
        """Run one statement. `status` is one of denied, limit, done, error."""
        rid = uuid.uuid4().hex[:12]
        agent = self.policy.agent_for_token(token or "")
        if agent is None:
            return self._end(rid, "?", database, sql, "denied", "unknown token")
        grant = agent.grants.get(database)
        if grant is None:
            return self._end(rid, agent.name, database, sql, "denied", f"database {database!r} is not allowed for {agent.name}")
        db = self.policy.databases[database]
        try:
            checked = check(sql, grant, db, self.policy.max_statement_chars)
        except Denied as e:
            return self._end(rid, agent.name, database, sql, "denied", str(e))
        if checked.effect in (CHANGE, DDL) and not self._take_slot(agent):
            return self._end(rid, agent.name, database, sql, "limit",
                             f"{agent.name} reached its daily limit of {agent.daily_limit} changing statements",
                             kind=checked.kind)
        if checked.as_ddl_role:
            dsn_env, role = db.dsn_env, db.ddl_role
        elif grant.dsn_env:
            dsn_env, role = grant.dsn_env, ""
        else:
            dsn_env, role = db.dsn_env, grant.role
        dsn = self.env.get(dsn_env)
        if not dsn:
            return self._end(rid, agent.name, database, sql, "error", f"the gate has no connection for {database!r} "
                             f"(environment variable {dsn_env} is not set)", kind=checked.kind)
        try:
            conn = self.connect(dsn)
        except Exception as e:   # noqa: BLE001 (any driver error; its text may hold the connection string)
            return self._end(rid, agent.name, database, sql, "error",
                             f"could not connect to {database!r} ({type(e).__name__})", kind=checked.kind)
        try:
            with conn.cursor() as cur:
                cur.execute(f"SET statement_timeout = {int(self.policy.statement_timeout_ms)}")
                cur.execute(f"SET lock_timeout = {int(self.policy.statement_timeout_ms)}")
                if role:
                    cur.execute(f"SET ROLE {_ident(role)}")
                cur.execute(sql)
                columns, rows, truncated = [], [], False
                if cur.description:
                    columns = [d[0] for d in cur.description]
                    got = cur.fetchmany(self.policy.max_rows + 1)
                    truncated = len(got) > self.policy.max_rows
                    rows = [[_plain(v) for v in row] for row in got[:self.policy.max_rows]]
                count = cur.rowcount
        except Exception as e:   # noqa: BLE001
            return self._end(rid, agent.name, database, sql, "error", _db_error(e), kind=checked.kind)
        finally:
            try:
                conn.close()
            except Exception:   # noqa: BLE001
                pass
        return self._end(rid, agent.name, database, sql, "done", "ok", kind=checked.kind, tables=checked.tables,
                         columns=columns, rows=rows, rowcount=count, truncated=truncated)

    def allowed(self, token: str) -> dict | None:
        """What this token may do, per database; None for an unknown token."""
        agent = self.policy.agent_for_token(token or "")
        if agent is None:
            return None
        return {db: _grant_view(g) for db, g in sorted(agent.grants.items())}

    def describe(self, token: str, database: str) -> dict:
        """Table structure (columns, types, nullability, defaults) of the tables in the agent's grant. Never rows."""
        rid = uuid.uuid4().hex[:12]
        agent = self.policy.agent_for_token(token or "")
        if agent is None or database not in agent.grants:
            return self._end(rid, agent.name if agent else "?", database, "(describe)", "denied",
                             "unknown token" if agent is None else f"database {database!r} is not allowed")
        grant, db = agent.grants[database], self.policy.databases[database]
        dsn = self.env.get(db.dsn_env)
        if not dsn:
            return self._end(rid, agent.name, database, "(describe)", "error",
                             f"environment variable {db.dsn_env} is not set", kind="describe")
        try:
            conn = self.connect(dsn)
            try:
                with conn.cursor() as cur:
                    cur.execute(DESCRIBE_SQL, (db.schema,))
                    found = cur.fetchall()
            finally:
                conn.close()
        except Exception as e:   # noqa: BLE001
            return self._end(rid, agent.name, database, "(describe)", "error", _db_error(e), kind="describe")
        known, tables = set(grant.known_tables()), {}
        for table, column, dtype, nullable, default in found:
            if table not in known and not grant.own(table):
                continue
            readable = grant.select_columns(table)
            tables.setdefault(table, []).append({
                "column": column, "type": dtype, "nullable": nullable == "YES", "default": default,
                "readable": bool(readable) and (readable == ALL or column in readable)})
        out = self._end(rid, agent.name, database, "(describe)", "done", "ok", kind="describe", tables=tuple(tables))
        out["structure"] = tables
        return out

    # --- pieces ----------------------------------------------------------------------------------------------------------
    def _take_slot(self, agent: Agent) -> bool:
        if not agent.daily_limit:
            return True
        key = (agent.name, self._now()[:10])
        with self._count_lock:
            if self._counts.get(key, 0) >= agent.daily_limit:
                return False
            self._counts[key] = self._counts.get(key, 0) + 1
            return True

    def _now(self) -> str:
        return dt.datetime.fromtimestamp(self.clock(), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _counts_from_audit(self) -> dict:
        counts: dict[tuple[str, str], int] = {}
        try:
            lines = Path(self.policy.audit_log).read_text(encoding="utf-8").splitlines()
        except OSError:
            return counts
        for line in lines:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("counted"):
                key = (str(row.get("agent")), str(row.get("at", ""))[:10])
                counts[key] = counts.get(key, 0) + 1
        return counts

    def _end(self, rid, agent, database, sql, status, reason, kind="", tables=(), **result) -> dict:
        counted = status in ("done", "error") and kind in ("insert", "update", "delete", "create_table",
                                                           "alter_table", "create_index")
        row = {"at": self._now(), "id": rid, "agent": agent, "database": database, "kind": kind,
               "tables": list(tables), "status": status, "reason": reason, "rowcount": result.get("rowcount"),
               "counted": counted, "sql": sql[:2000] if isinstance(sql, str) else None}
        with self._audit_lock:
            path = Path(self.policy.audit_log)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
        return {"id": rid, "status": status, "ok": status == "done", "reason": reason, "kind": kind, **result}


def _grant_view(g: Grant) -> dict:
    return {"select": {t: sorted(c) for t, c in sorted(g.select.items())}, "insert": sorted(g.insert),
            "update": {t: sorted(c) for t, c in sorted(g.update.items())}, "delete": sorted(g.delete),
            "create_table": g.create_table.pattern if g.create_table else None,
            "alter_add": sorted(g.alter_add), "create_index": sorted(g.create_index),
            "where_required": g.where_required}


def _plain(v):
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _plain(x) for k, x in v.items()}
    if isinstance(v, (bytes, memoryview)):
        return f"[{len(bytes(v))} bytes]"
    return str(v)


def _db_error(e: Exception) -> str:
    """The database's main message and code only. Its DETAIL line can quote whole rows, hidden columns included."""
    diag = getattr(e, "diag", None)
    primary = getattr(diag, "message_primary", None)
    code = getattr(e, "sqlstate", None) or getattr(diag, "sqlstate", None)
    if primary:
        return f"{primary} (SQLSTATE {code})" if code else str(primary)
    return f"database error ({type(e).__name__})"
