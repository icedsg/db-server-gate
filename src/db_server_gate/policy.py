"""The policy: which agent may send which kind of SQL statement about which tables and columns.

One TOML file. Everything not written down is denied. Connection strings are never in the policy: it names the
environment variable that holds them.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
IDENT = re.compile(r"^[a-z_][a-z0-9_$]{0,62}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
ALL = frozenset({"*"})

# Functions a statement may call. Short on purpose: nothing that reads files, sleeps, changes settings, runs SQL
# from text or reaches another server. Add more per agent with `functions`.
DEFAULT_FUNCTIONS = frozenset("""
count sum min max avg bool_and bool_or array_agg string_agg
lower upper initcap length char_length octet_length trim btrim ltrim rtrim substring substr replace concat concat_ws
left right position strpos split_part starts_with md5 to_hex
abs round ceil ceiling floor trunc mod power sqrt greatest least
now current_timestamp date_trunc date_part extract to_char to_date to_timestamp age timezone make_date
coalesce nullif gen_random_uuid
array_length cardinality unnest_none jsonb_build_object json_build_object to_jsonb to_json
""".split()) - {"unnest_none"}


class PolicyError(ValueError):
    """The policy file is wrong. Raised at load time, so a bad policy never serves a request."""


@dataclass(frozen=True)
class Grant:
    """What one agent may do in one database."""
    select: dict[str, frozenset[str]]          # table -> column names, or {"*"}
    insert: frozenset[str]
    update: dict[str, frozenset[str]]          # table -> columns it may set
    delete: frozenset[str]
    create_table: re.Pattern[str] | None       # names of tables the agent may create; those are its own tables
    alter_add: frozenset[str]                  # ADD COLUMN / ADD CONSTRAINT on these existing tables
    create_index: frozenset[str]
    functions: frozenset[str]
    where_required: bool = True
    role: str = ""                             # the database role that carries the grants (SET ROLE)
    dsn_env: str = ""                          # optional: a login of that role, used in place of SET ROLE

    def own(self, table: str) -> bool:
        return bool(self.create_table and self.create_table.fullmatch(table))

    def select_columns(self, table: str) -> frozenset[str] | None:
        if self.own(table):
            return ALL
        return self.select.get(table)

    def update_columns(self, table: str) -> frozenset[str] | None:
        if self.own(table):
            return ALL
        return self.update.get(table)

    def known_tables(self) -> list[str]:
        return sorted(set(self.select) | self.insert | set(self.update) | self.delete | self.alter_add | self.create_index)


@dataclass(frozen=True)
class Database:
    name: str
    dsn_env: str
    schema: str = "public"
    ddl_role: str = ""          # ALTER and CREATE INDEX on tables the agent does not own run as this role


@dataclass(frozen=True)
class Agent:
    name: str
    token_sha256: str
    grants: dict[str, Grant]    # database -> grant
    daily_limit: int = 0        # changing statements per UTC day; 0 = no limit


@dataclass(frozen=True)
class Policy:
    agents: dict[str, Agent]
    databases: dict[str, Database]
    audit_log: str = "audit.jsonl"
    statement_timeout_ms: int = 5000
    max_rows: int = 500
    max_statement_chars: int = 20000
    agents_group: str = "db_server_gate_agents"

    def agent_for_token(self, token: str) -> Agent | None:
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        found = None
        for agent in self.agents.values():
            if hmac.compare_digest(agent.token_sha256, digest):
                found = agent
        return found


def load(path: str | Path) -> Policy:
    path = Path(path)
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as e:
        raise PolicyError(f"{path}: not valid TOML: {e}") from e
    return parse(doc, base=path.parent)


def parse(doc: dict, base: Path | None = None) -> Policy:
    _only(doc, {"gate", "databases", "agents"}, "the policy")
    gate = _table(doc.get("gate", {}), "gate")
    _only(gate, {"audit_log", "statement_timeout_ms", "max_rows", "max_statement_chars", "agents_group"}, "[gate]")
    databases = {}
    for name, d in _table(doc.get("databases", {}), "databases").items():
        _name(name, "database")
        d = _table(d, f"databases.{name}")
        _only(d, {"dsn_env", "schema", "ddl_role"}, f"[databases.{name}]")
        dsn_env = d.get("dsn_env")
        if not isinstance(dsn_env, str) or not re.fullmatch(r"[A-Z_][A-Z0-9_]*", dsn_env):
            raise PolicyError(f"databases.{name}.dsn_env must name an environment variable (the connection string "
                              "itself never goes in the policy)")
        databases[name] = Database(name, dsn_env, _ident(d.get("schema", "public"), f"databases.{name}.schema"),
                                   _ident(d["ddl_role"], f"databases.{name}.ddl_role") if d.get("ddl_role") else "")
    agents, seen = {}, {}
    for name, a in _table(doc.get("agents", {}), "agents").items():
        _name(name, "agent")
        where = f"agents.{name}"
        a = _table(a, where)
        _only(a, {"token_sha256", "daily_limit", "databases"}, f"[{where}]")
        digest = a.get("token_sha256")
        if not isinstance(digest, str) or not SHA256.fullmatch(digest):
            raise PolicyError(f"{where}.token_sha256 must be the sha256 of the agent's token (64 hex characters)")
        if digest in seen:
            raise PolicyError(f"agents {seen[digest]} and {name} share one token")
        seen[digest] = name
        grants = {}
        for db, g in _table(a.get("databases", {}), f"{where}.databases").items():
            if db not in databases:
                raise PolicyError(f"{where}.databases: no database called {db!r}")
            grants[db] = _grant(g, f"{where}.databases.{db}", databases[db])
        agents[name] = Agent(name, digest, grants, _count(a.get("daily_limit", 0), f"{where}.daily_limit"))
    audit = str(gate.get("audit_log", "audit.jsonl"))
    if base is not None and not Path(audit).is_absolute():
        audit = str(base / audit)
    return Policy(agents, databases, audit,
                  _count(gate.get("statement_timeout_ms", 5000), "gate.statement_timeout_ms", least=1),
                  _count(gate.get("max_rows", 500), "gate.max_rows", least=1),
                  _count(gate.get("max_statement_chars", 20000), "gate.max_statement_chars", least=1),
                  _ident(gate.get("agents_group", "db_server_gate_agents"), "gate.agents_group"))


def _grant(g: object, where: str, db: Database) -> Grant:
    g = _table(g, where)
    _only(g, {"select", "insert", "update", "delete", "create_table", "alter_add", "create_index", "functions",
              "where_required", "role", "dsn_env"}, f"[{where}]")
    create = g.get("create_table")
    pattern = None
    if create is not None:
        if not isinstance(create, str) or not create:
            raise PolicyError(f"{where}.create_table must be a pattern for the table names the agent may create, "
                              'for example "^scratch_[a-z0-9_]+$"')
        try:
            pattern = re.compile(create)
        except re.error as e:
            raise PolicyError(f"{where}.create_table: bad regular expression: {e}") from e
        if pattern.fullmatch("") is not None or pattern.fullmatch("users") or pattern.fullmatch("x" * 40):
            raise PolicyError(f"{where}.create_table matches almost any name; give the agent's tables a prefix")
    functions = set(DEFAULT_FUNCTIONS)
    for f in _names(g.get("functions", []), f"{where}.functions"):
        functions.add(f)
    role, dsn_env = g.get("role", ""), g.get("dsn_env", "")
    if role:
        _ident(role, f"{where}.role")
    if dsn_env and not (isinstance(dsn_env, str) and re.fullmatch(r"[A-Z_][A-Z0-9_]*", dsn_env)):
        raise PolicyError(f"{where}.dsn_env must name an environment variable")
    if not role:
        raise PolicyError(f"{where}.role is required: the database role that carries this agent's grants, so the "
                          "database enforces the same limits as the gate")
    alter = frozenset(_names(g.get("alter_add", []), f"{where}.alter_add"))
    index = frozenset(_names(g.get("create_index", []), f"{where}.create_index"))
    if (alter or index) and not db.ddl_role:
        raise PolicyError(f"{where}: alter_add and create_index on existing tables need databases.{db.name}.ddl_role "
                          "(PostgreSQL lets only a table's owner alter it)")
    where_required = g.get("where_required", True)
    if not isinstance(where_required, bool):
        raise PolicyError(f"{where}.where_required must be true or false")
    return Grant(_columns(g.get("select", {}), f"{where}.select"),
                 frozenset(_names(g.get("insert", []), f"{where}.insert")),
                 _columns(g.get("update", {}), f"{where}.update"),
                 frozenset(_names(g.get("delete", []), f"{where}.delete")),
                 pattern, alter, index, frozenset(functions), where_required, role, dsn_env)


def _columns(raw: object, where: str) -> dict[str, frozenset[str]]:
    out = {}
    for table, cols in _table(raw, where).items():
        _ident(table, f"{where}: table")
        if not isinstance(cols, list) or not cols or not all(isinstance(c, str) for c in cols):
            raise PolicyError(f'{where}.{table} must be a list of column names, or ["*"] for every column')
        if "*" in cols and len(cols) > 1:
            raise PolicyError(f'{where}.{table}: use ["*"] alone or name the columns')
        for c in cols:
            if c != "*":
                _ident(c, f"{where}.{table}: column")
        out[table] = frozenset(cols)
    return out


def _names(raw: object, where: str) -> list[str]:
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        raise PolicyError(f"{where} must be a list of names")
    return [_ident(x, where) for x in raw]


def _ident(raw: object, where: str) -> str:
    if not isinstance(raw, str) or not IDENT.fullmatch(raw):
        raise PolicyError(f"{where}: {raw!r} is not a plain lower-case SQL name")
    return raw


def _count(raw: object, where: str, least: int = 0) -> int:
    if not isinstance(raw, int) or isinstance(raw, bool) or raw < least:
        raise PolicyError(f"{where} must be a whole number, {least} or more")
    return raw


def _table(raw: object, where: str) -> dict:
    if not isinstance(raw, dict):
        raise PolicyError(f"{where} must be a table")
    return raw


def _only(table: dict, known: set[str], where: str) -> None:
    extra = sorted(set(table) - known)
    if extra:
        raise PolicyError(f"{where}: unknown key(s) {', '.join(extra)}")


def _name(name: str, what: str) -> None:
    if not NAME.fullmatch(name):
        raise PolicyError(f"{name!r} is not a usable {what} name")
