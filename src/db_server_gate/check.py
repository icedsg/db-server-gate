"""Decides whether one SQL statement is inside an agent's grant.

The statement is parsed with PostgreSQL's own parser (libpg_query, through pglast) and every node of the tree is
visited. A node type, a field or an option this file does not know is refused: new syntax is denied until someone
adds it here on purpose. Text matching is never used.
"""
from __future__ import annotations

from dataclasses import dataclass

from pglast import parse_sql
from pglast.parser import ParseError

from .policy import ALL, Database, Grant

IGNORED = {"@", "location", "rexpr_list_start", "rexpr_list_end", "rtindex", "stmt_len", "stmt_location"}
READ, CHANGE, DDL = "read", "change", "ddl"


class Denied(Exception):
    """The statement is outside the grant. The message says why, in words the agent can act on."""


@dataclass(frozen=True)
class Checked:
    kind: str                 # select, insert, update, delete, create_table, alter_table, create_index
    effect: str               # read, change or ddl
    tables: tuple[str, ...]
    as_ddl_role: bool = False  # run as the database's ddl_role (ALTER / CREATE INDEX on a table the agent does not own)


def check(sql: str, grant: Grant, db: Database, max_chars: int = 20000) -> Checked:
    if not isinstance(sql, str) or not sql.strip():
        raise Denied("send one SQL statement")
    if len(sql) > max_chars:
        raise Denied(f"the statement is longer than {max_chars} characters")
    try:
        parsed = parse_sql(sql)
    except ParseError as e:
        raise Denied(f"PostgreSQL cannot parse this: {e}") from e
    if len(parsed) != 1:
        raise Denied(f"send exactly one statement per call (got {len(parsed)})")
    node = parsed[0].stmt(skip_none=True)
    c = _Checker(grant, db)
    handler = {"SelectStmt": c.top_select, "InsertStmt": c.insert, "UpdateStmt": c.update, "DeleteStmt": c.delete,
               "CreateStmt": c.create_table, "AlterTableStmt": c.alter_table, "IndexStmt": c.create_index}.get(node["@"])
    if handler is None:
        raise Denied(f"{_words(node['@'])} statements are not allowed")
    return handler(node)


def _words(cls: str) -> str:
    return cls.removesuffix("Stmt") or cls


def _default(v) -> bool:
    if isinstance(v, dict):
        return "#" in v and v.get("value") == 0
    return v is None or v is False or v == 0 or v == "" or v == "\x00" or v == [] or v == ()


def _take(node, cls: str, known: set[str]) -> dict:
    """The node must be a `cls`, and every field outside `known` must still have its do-nothing value."""
    if not isinstance(node, dict) or node.get("@") != cls:
        got = node.get("@") if isinstance(node, dict) else type(node).__name__
        raise Denied(f"{got} is not allowed here")
    for key, value in node.items():
        if key in IGNORED or key in known:
            continue
        if not _default(value):
            raise Denied(f"{cls}: {key} is not supported")
    return node


def _enum(node: dict, key: str) -> str:
    v = node.get(key)
    return v["name"] if isinstance(v, dict) else ""


def _strings(items, what: str) -> list[str]:
    out = []
    for item in items or []:
        if not isinstance(item, dict) or item.get("@") != "String":
            raise Denied(f"{what} must be plain names")
        out.append(item["sval"])
    return out


class _Scope:
    """Tables visible to an expression: one dict per query level (alias -> table name, or None for a subquery
    in FROM), innermost last."""

    def __init__(self, levels=(), order_names=frozenset(), free=False, columns=True, sublinks=True):
        self.levels, self.order_names, self.free = list(levels), order_names, free
        self.columns, self.sublinks = columns, sublinks

    def with_(self, **kw) -> "_Scope":
        s = _Scope(self.levels, self.order_names, self.free, self.columns, self.sublinks)
        for k, v in kw.items():
            setattr(s, k, v)
        return s


class _Checker:
    def __init__(self, grant: Grant, db: Database):
        self.g, self.db = grant, db
        self.tables: list[str] = []

    # --- tables and columns --------------------------------------------------------------------------------------------
    def table(self, rv, what: str = "table") -> tuple[str, str]:
        """-> (table name, alias). Refuses other schemas, other databases, temp tables and renamed columns."""
        rv = _take(rv, "RangeVar", {"relname", "schemaname", "inh", "relpersistence", "alias"})
        if rv.get("schemaname") not in (None, self.db.schema):
            raise Denied(f"schema {rv['schemaname']!r} is not allowed (only {self.db.schema!r})")
        if rv.get("relpersistence") != "p":
            raise Denied("temporary and unlogged tables are not allowed")
        name, alias = rv["relname"], rv["relname"]
        if rv.get("alias"):
            a = _take(rv["alias"], "Alias", {"aliasname"})     # colnames would rename columns past the column list
            alias = a["aliasname"]
        if name not in self.tables:
            self.tables.append(name)
        return name, alias

    def readable(self, table: str) -> frozenset[str]:
        cols = self.g.select_columns(table)
        if cols is None:
            raise Denied(f"reading table {table!r} is not allowed")
        return cols

    def column(self, node: dict, s: _Scope) -> None:
        node = _take(node, "ColumnRef", {"fields"})
        fields = node["fields"]
        if not s.columns:
            raise Denied("column names are not allowed here, only values")
        star = isinstance(fields[-1], dict) and fields[-1].get("@") == "A_Star"
        names = _strings(fields[:-1] if star else fields, "column references")
        if s.free:
            if star or len(names) != 1:
                raise Denied("use plain column names of the table itself here")
            return
        if len(names) > 2 or (star and len(names) > 1):
            raise Denied("write columns as column or alias.column")
        if star and not names:                                   # SELECT *
            for table in (s.levels[-1] if s.levels else {}).values():
                self.need(table, "*")
            return
        if star or len(names) == 2:                               # alias.* or alias.column
            alias = names[0]
            for level in reversed(s.levels):
                if alias in level:
                    self.need(level[alias], "*" if star else names[1])
                    return
            raise Denied(f"{alias!r} is not a table or alias of this query")
        name = names[0]
        if name in s.order_names:
            return
        for level in reversed(s.levels):
            if name in level:                                     # the bare alias is the whole row
                self.need(level[name], "*")
                return
        for level in s.levels:
            for table in level.values():
                self.need(table, name, hint=len([t for lv in s.levels for t in lv.values() if t]) > 1)

    def need(self, table: str | None, column: str, hint: bool = False) -> None:
        if table is None:                                         # a subquery in FROM: checked where it was written
            return
        cols = self.readable(table)
        if cols is ALL or cols == ALL or column in cols:
            return
        if column == "*":
            raise Denied(f"not every column of {table!r} may be read: name the columns ({', '.join(sorted(cols))})")
        extra = " (write alias.column so it is clear which table it belongs to)" if hint else ""
        raise Denied(f"reading column {column!r} of {table!r} is not allowed{extra}")

    # --- expressions ---------------------------------------------------------------------------------------------------
    def expr(self, n, s: _Scope) -> None:
        if n is None:
            return
        if isinstance(n, (list, tuple)):
            for item in n:
                self.expr(item, s)
            return
        if not isinstance(n, dict) or "@" not in n:
            raise Denied("unsupported expression")
        cls = n["@"]
        if cls in ("A_Const", "SetToDefault", "Integer", "Float", "String", "Boolean"):
            return
        if cls == "ColumnRef":
            return self.column(n, s)
        if cls == "A_Expr":
            _take(n, cls, {"kind", "name", "lexpr", "rexpr"})
            if _enum(n, "kind") not in {"AEXPR_OP", "AEXPR_OP_ANY", "AEXPR_OP_ALL", "AEXPR_IN", "AEXPR_LIKE",
                                         "AEXPR_ILIKE", "AEXPR_SIMILAR", "AEXPR_BETWEEN", "AEXPR_NOT_BETWEEN",
                                         "AEXPR_BETWEEN_SYM", "AEXPR_NOT_BETWEEN_SYM", "AEXPR_NULLIF",
                                         "AEXPR_DISTINCT", "AEXPR_NOT_DISTINCT"}:
                raise Denied("this kind of expression is not supported")
            op = _strings(n.get("name"), "operators")
            if len(op) > 2 or (len(op) == 2 and op[0] != "pg_catalog"):
                raise Denied("operators from other schemas are not allowed")
            self.expr(n.get("lexpr"), s)
            return self.expr(n.get("rexpr"), s)
        if cls == "BoolExpr":
            _take(n, cls, {"boolop", "args"})
            return self.expr(n["args"], s)
        if cls in ("NullTest", "BooleanTest"):
            _take(n, cls, {"arg", "nulltesttype", "booltesttype"})
            return self.expr(n["arg"], s)
        if cls in ("CoalesceExpr", "MinMaxExpr", "RowExpr"):
            _take(n, cls, {"args", "op", "row_format"})
            return self.expr(n.get("args"), s)
        if cls == "A_ArrayExpr":
            _take(n, cls, {"elements"})
            return self.expr(n.get("elements"), s)
        if cls == "CaseExpr":
            _take(n, cls, {"arg", "args", "defresult"})
            self.expr(n.get("arg"), s)
            for when in n.get("args") or []:
                _take(when, "CaseWhen", {"expr", "result"})
                self.expr(when["expr"], s)
                self.expr(when["result"], s)
            return self.expr(n.get("defresult"), s)
        if cls == "TypeCast":
            _take(n, cls, {"arg", "typeName"})
            self.type_name(n["typeName"])
            return self.expr(n["arg"], s)
        if cls == "CollateClause":
            _take(n, cls, {"arg", "collname"})
            return self.expr(n.get("arg"), s)
        if cls == "SQLValueFunction":
            _take(n, cls, {"op", "typmod"})
            return
        if cls == "FuncCall":
            _take(n, cls, {"funcname", "args", "agg_order", "agg_filter", "agg_star", "agg_distinct", "funcformat"})
            name = _strings(n["funcname"], "function names")
            if len(name) > 2 or (len(name) == 2 and name[0] != "pg_catalog") or name[-1] not in self.g.functions:
                raise Denied(f"function {'.'.join(name)}() is not allowed")
            self.expr(n.get("args"), s)
            for sort in n.get("agg_order") or []:
                self.sort_by(sort, s)
            return self.expr(n.get("agg_filter"), s)
        if cls == "SubLink":
            _take(n, cls, {"subLinkType", "testexpr", "operName", "subselect"})
            if not s.sublinks:
                raise Denied("subqueries are not allowed here")
            self.expr(n.get("testexpr"), s)
            return self.select(n["subselect"], s.levels)
        raise Denied(f"{cls} is not supported")

    def type_name(self, t) -> None:
        t = _take(t, "TypeName", {"names", "typmods", "typemod", "arrayBounds"})
        names = _strings(t["names"], "type names")
        if len(names) > 2 or (len(names) == 2 and names[0] != "pg_catalog"):
            raise Denied("types from other schemas are not allowed")
        for m in t.get("typmods") or []:
            if not isinstance(m, dict) or m.get("@") != "A_Const":
                raise Denied("type sizes must be plain numbers")

    def sort_by(self, n, s: _Scope) -> None:
        n = _take(n, "SortBy", {"node", "sortby_dir", "sortby_nulls"})
        self.expr(n["node"], s)

    # --- SELECT --------------------------------------------------------------------------------------------------------
    def top_select(self, n: dict) -> Checked:
        self.select(n, [])
        return Checked("select", READ, tuple(self.tables))

    def select(self, n, outer: list) -> None:
        n = _take(n, "SelectStmt", {"targetList", "fromClause", "whereClause", "groupClause", "havingClause",
                                    "sortClause", "limitCount", "limitOffset", "limitOption", "distinctClause",
                                    "valuesLists", "op", "all", "larg", "rarg"})
        values_only = _Scope(columns=False, sublinks=False)
        if _enum(n, "op") not in ("", "SETOP_NONE"):
            self.select(n["larg"], outer)
            self.select(n["rarg"], outer)
            for sort in n.get("sortClause") or []:
                node = _take(sort, "SortBy", {"node", "sortby_dir", "sortby_nulls"})["node"]
                if node.get("@") == "ColumnRef":
                    if len(_strings(_take(node, "ColumnRef", {"fields"})["fields"], "ORDER BY names")) != 1:
                        raise Denied("ORDER BY of a UNION takes result column names or numbers")
                elif node.get("@") != "A_Const":
                    raise Denied("ORDER BY of a UNION takes result column names or numbers")
            self.expr(n.get("limitCount"), values_only)
            return self.expr(n.get("limitOffset"), values_only)
        level: dict[str, str | None] = {}
        joins: list[dict] = []
        for item in n.get("fromClause") or []:
            self.from_item(item, level, outer, joins)
        s = _Scope([*outer, level])
        for j in joins:
            for col in _strings(j.get("usingClause"), "USING columns"):
                for table in level.values():
                    self.need(table, col)
            self.expr(j.get("quals"), s)
        outputs = set()
        for target in n.get("targetList") or []:
            t = _take(target, "ResTarget", {"name", "val"})
            if t.get("name"):
                outputs.add(t["name"])
            self.expr(t.get("val"), s)
        self.expr(n.get("whereClause"), s)
        self.expr(n.get("groupClause"), s)
        self.expr(n.get("havingClause"), s)
        self.expr([d for d in n.get("distinctClause") or [] if d is not None], s)
        for sort in n.get("sortClause") or []:
            self.sort_by(sort, s.with_(order_names=frozenset(outputs)))
        self.expr(n.get("limitCount"), values_only)
        self.expr(n.get("limitOffset"), values_only)
        for row in n.get("valuesLists") or []:
            self.expr(row, s)

    def from_item(self, item, level: dict, outer: list, joins: list) -> None:
        cls = item.get("@") if isinstance(item, dict) else None
        if cls == "RangeVar":
            name, alias = self.table(item)
            self.readable(name)
        elif cls == "RangeSubselect":
            item = _take(item, cls, {"subquery", "alias"})
            if not item.get("alias"):
                raise Denied("a subquery in FROM needs an alias")
            alias = _take(item["alias"], "Alias", {"aliasname", "colnames"})["aliasname"]
            self.select(item["subquery"], outer)
            name = None
        elif cls == "JoinExpr":
            item = _take(item, cls, {"jointype", "larg", "rarg", "usingClause", "quals"})
            if _enum(item, "jointype") not in ("JOIN_INNER", "JOIN_LEFT", "JOIN_RIGHT", "JOIN_FULL"):
                raise Denied("this kind of join is not supported")
            self.from_item(item["larg"], level, outer, joins)
            self.from_item(item["rarg"], level, outer, joins)
            joins.append(item)
            return
        else:
            raise Denied(f"{cls or 'this'} is not allowed in FROM (tables, joins and subqueries only)")
        if alias in level:
            raise Denied(f"alias {alias!r} is used twice")
        level[alias] = name

    # --- INSERT, UPDATE, DELETE ----------------------------------------------------------------------------------------
    def returning(self, n: dict, s: _Scope) -> None:
        if n.get("returningClause"):
            r = _take(n["returningClause"], "ReturningClause", {"exprs"})
            for target in r["exprs"]:
                self.expr(_take(target, "ResTarget", {"name", "val"}).get("val"), s)
        for target in n.get("returningList") or []:              # older parser versions
            self.expr(_take(target, "ResTarget", {"name", "val"}).get("val"), s)

    def insert(self, n: dict) -> Checked:
        n = _take(n, "InsertStmt", {"relation", "cols", "selectStmt", "onConflictClause", "returningClause",
                                    "returningList"})
        table, alias = self.table(n["relation"])
        if not (table in self.g.insert or self.g.own(table)):
            raise Denied(f"inserting into {table!r} is not allowed")
        for col in n.get("cols") or []:
            _take(col, "ResTarget", {"name"})                    # no array or field assignment
        if n.get("selectStmt"):
            if not (isinstance(n["selectStmt"], dict) and n["selectStmt"].get("valuesLists")):
                raise Denied("INSERT takes VALUES only (INSERT ... SELECT is not allowed)")
            sel = _take(n["selectStmt"], "SelectStmt", {"valuesLists", "limitOption", "op"})
            for row in sel["valuesLists"]:
                self.expr(row, _Scope(columns=False, sublinks=False))
        if n.get("onConflictClause"):
            if _enum(n["onConflictClause"], "action") != "ONCONFLICT_NOTHING":
                raise Denied("ON CONFLICT DO NOTHING is allowed; DO UPDATE is not")
            oc = _take(n["onConflictClause"], "OnConflictClause", {"action", "infer"})
            if oc.get("infer"):
                infer = _take(oc["infer"], "InferClause", {"indexElems", "conname"})
                for el in infer.get("indexElems") or []:
                    _take(el, "IndexElem", {"name", "ordering", "nulls_ordering"})
        self.returning(n, _Scope([{alias: table}], sublinks=False))
        return Checked("insert", CHANGE, (table,))

    def update(self, n: dict) -> Checked:
        n = _take(n, "UpdateStmt", {"relation", "targetList", "whereClause", "returningClause", "returningList"})
        table, alias = self.table(n["relation"])
        allowed = self.g.update_columns(table)
        if allowed is None:
            raise Denied(f"updating {table!r} is not allowed")
        s = _Scope([{alias: table}], sublinks=False)
        for target in n["targetList"]:
            t = _take(target, "ResTarget", {"name", "val"})
            if allowed != ALL and t["name"] not in allowed:
                raise Denied(f"setting column {t['name']!r} of {table!r} is not allowed")
            self.expr(t.get("val"), s)
        self.where(n, s, "UPDATE")
        self.returning(n, s)
        return Checked("update", CHANGE, (table,))

    def delete(self, n: dict) -> Checked:
        n = _take(n, "DeleteStmt", {"relation", "whereClause", "returningClause", "returningList"})
        table, alias = self.table(n["relation"])
        if not (table in self.g.delete or self.g.own(table)):
            raise Denied(f"deleting from {table!r} is not allowed")
        s = _Scope([{alias: table}], sublinks=False)
        self.where(n, s, "DELETE")
        self.returning(n, s)
        return Checked("delete", CHANGE, (table,))

    def where(self, n: dict, s: _Scope, what: str) -> None:
        if n.get("whereClause") is None and self.g.where_required:
            raise Denied(f"{what} needs a WHERE clause")
        self.expr(n.get("whereClause"), s)      # read rules apply: a WHERE on a hidden column would leak it by row count

    # --- CREATE TABLE, ALTER TABLE ADD, CREATE INDEX -------------------------------------------------------------------
    def create_table(self, n: dict) -> Checked:
        n = _take(n, "CreateStmt", {"relation", "tableElts", "if_not_exists"})
        table, _ = self.table(n["relation"])
        if not self.g.own(table):
            raise Denied(f"creating a table called {table!r} is not allowed" +
                         (f" (names must match {self.g.create_table.pattern})" if self.g.create_table else ""))
        s = _Scope(free=True, sublinks=False)
        for el in n.get("tableElts") or []:
            if isinstance(el, dict) and el.get("@") == "ColumnDef":
                self.column_def(el, s)
            else:
                self.constraint(el, s, own=True, table=table)
        return Checked("create_table", DDL, (table,))

    def column_def(self, n, s: _Scope, own: bool = True, table: str = "") -> None:
        n = _take(n, "ColumnDef", {"colname", "typeName", "constraints", "is_local", "collClause", "identity",
                                   "generated"})
        self.type_name(n["typeName"])
        if n.get("collClause"):
            _take(n["collClause"], "CollateClause", {"collname"})
        for c in n.get("constraints") or []:
            self.constraint(c, s, own, table)

    def constraint(self, n, s: _Scope, own: bool, table: str) -> None:
        n = _take(n, "Constraint", {"contype", "conname", "raw_expr", "keys", "pktable", "fk_attrs", "pk_attrs",
                                    "is_enforced", "initially_valid", "generated_when", "generated_kind",
                                    "fk_matchtype", "fk_upd_action", "fk_del_action", "is_no_inherit", "skip_validation"})
        kind = _enum(n, "contype") or "CONSTR_NULL"
        if kind not in {"CONSTR_NULL", "CONSTR_NOTNULL", "CONSTR_DEFAULT", "CONSTR_IDENTITY", "CONSTR_GENERATED",
                        "CONSTR_CHECK", "CONSTR_PRIMARY", "CONSTR_UNIQUE", "CONSTR_FOREIGN"}:
            raise Denied("this kind of constraint is not supported")
        if n.get("fk_upd_action") not in (None, "\x00", "a", "r") or n.get("fk_del_action") not in (None, "\x00", "a", "r"):
            raise Denied("foreign keys may not cascade, set null or set default")
        if kind == "CONSTR_DEFAULT":
            self.expr(n.get("raw_expr"), _Scope(columns=False, sublinks=False))
        else:
            self.expr(n.get("raw_expr"), s)
        keys = _strings(n.get("keys"), "constraint columns")
        if not own:                                              # on someone else's table a unique or check constraint
            for col in keys:                                     # that fails would tell what the hidden rows hold
                self.need(table, col)
        if kind == "CONSTR_FOREIGN":
            target, _ = self.table(n["pktable"])
            cols = _strings(n.get("pk_attrs"), "referenced columns") or ["*"]
            for col in cols:
                self.need(target, col)

    def alter_table(self, n: dict) -> Checked:
        n = _take(n, "AlterTableStmt", {"relation", "cmds", "objtype", "missing_ok"})
        if _enum(n, "objtype") != "OBJECT_TABLE":
            raise Denied("only ALTER TABLE is allowed")
        table, alias = self.table(n["relation"])
        own = self.g.own(table)
        if not (own or table in self.g.alter_add):
            raise Denied(f"altering {table!r} is not allowed")
        s = _Scope(free=True, sublinks=False) if own else _Scope([{alias: table}], sublinks=False)
        for cmd in n["cmds"]:
            sub = _enum(cmd, "subtype") if isinstance(cmd, dict) else ""
            if sub not in ("AT_AddColumn", "AT_AddConstraint"):
                raise Denied("ALTER TABLE may only ADD COLUMN or ADD CONSTRAINT "
                             "(no drop, rename, type change or owner change)")
            cmd = _take(cmd, "AlterTableCmd", {"subtype", "def_", "def", "missing_ok"})
            definition = cmd.get("def_") or cmd.get("def")
            if sub == "AT_AddColumn":
                self.column_def(definition, s, own, table)
            else:
                self.constraint(definition, s, own, table)
        return Checked("alter_table", DDL, (table,), as_ddl_role=not own)

    def create_index(self, n: dict) -> Checked:
        n = _take(n, "IndexStmt", {"idxname", "relation", "accessMethod", "indexParams", "whereClause", "unique",
                                   "concurrent", "if_not_exists"})
        table, alias = self.table(n["relation"])
        own = self.g.own(table)
        if not (own or table in self.g.create_index):
            raise Denied(f"creating an index on {table!r} is not allowed")
        if n.get("accessMethod") not in ("btree", "hash", "gin", "gist", "brin"):
            raise Denied("this index type is not supported")
        s = _Scope(free=True, sublinks=False) if own else _Scope([{alias: table}], sublinks=False)
        for el in n["indexParams"]:
            el = _take(el, "IndexElem", {"name", "expr", "ordering", "nulls_ordering", "opclass"})
            if el.get("name") and not own:
                self.need(table, el["name"])
            self.expr(el.get("expr"), s)
            _strings(el.get("opclass"), "operator classes")
        self.expr(n.get("whereClause"), s)
        return Checked("create_index", DDL, (table,), as_ddl_role=not own)
