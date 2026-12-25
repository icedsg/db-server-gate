"""Command line: check a policy, test a statement against it, print the grants for the database, serve the API or MCP."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys

from .check import Denied, check
from .gate import Gate
from .policy import PolicyError, load
from .render import render
from .server import serve


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="db-server-gate", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("check", help="load the policy and list who may do what")
    p.add_argument("policy")
    p = sub.add_parser("explain", help="would this statement be allowed for this agent (nothing is run)")
    p.add_argument("policy"), p.add_argument("agent"), p.add_argument("database"), p.add_argument("sql")
    p = sub.add_parser("grants", help="print the SQL that makes the database enforce the policy (roles, grants, guards)")
    p.add_argument("policy"), p.add_argument("database")
    p = sub.add_parser("query", help="run one statement; the token is read from DB_SERVER_GATE_TOKEN")
    p.add_argument("policy"), p.add_argument("database"), p.add_argument("sql")
    p = sub.add_parser("serve", help="serve the HTTP API")
    p.add_argument("policy"), p.add_argument("--host", default="127.0.0.1"), p.add_argument("--port", type=int, default=8792)
    sub.add_parser("token", help="make a new token and print it once with its sha256 for the policy")
    p = sub.add_parser("mcp", help="MCP server on stdio for an agent, a client of a running gate; "
                                   "the token is read from DB_SERVER_GATE_TOKEN")
    p.add_argument("--url", default="http://127.0.0.1:8792", help="the gate's HTTP API (default %(default)s)")
    args = ap.parse_args(argv)

    if args.cmd == "token":
        token = secrets.token_urlsafe(32)
        print(f"token (give it to the agent, shown once): {token}")
        print(f'token_sha256 = "{hashlib.sha256(token.encode()).hexdigest()}"')
        return 0
    if args.cmd == "mcp":
        from .mcp import main_mcp
        return main_mcp(args.url)
    try:
        policy = load(args.policy)
    except (PolicyError, OSError) as e:
        print(f"policy not loaded: {e}", file=sys.stderr)
        return 2
    if args.cmd == "check":
        print(f"policy ok: {len(policy.agents)} agent(s), {len(policy.databases)} database(s)")
        for agent in policy.agents.values():
            print(f"  {agent.name}" + (f", {agent.daily_limit} changing statements a day" if agent.daily_limit else ""))
            for db, g in sorted(agent.grants.items()):
                print(f"    {db} as role {g.role}")
                for table, cols in sorted(g.select.items()):
                    print(f"      read    {table}: {', '.join(sorted(cols))}")
                for label, names in (("insert ", g.insert), ("delete ", g.delete), ("add to ", g.alter_add),
                                     ("index  ", g.create_index)):
                    if names:
                        print(f"      {label} {', '.join(sorted(names))}")
                for table, cols in sorted(g.update.items()):
                    print(f"      update  {table}: {', '.join(sorted(cols))}")
                if g.create_table:
                    print(f"      create  tables named like {g.create_table.pattern}")
        return 0
    if args.cmd in ("explain", "grants") and args.database not in policy.databases:
        print(f"no database called {args.database!r} in the policy", file=sys.stderr)
        return 2
    if args.cmd == "grants":
        print(render(policy, args.database), end="")
        return 0
    if args.cmd == "explain":
        agent = policy.agents.get(args.agent)
        grant = agent.grants.get(args.database) if agent else None
        if grant is None:
            print(f"denied: {args.agent!r} has no grant on {args.database!r}")
            return 1
        try:
            c = check(args.sql, grant, policy.databases[args.database], policy.max_statement_chars)
        except Denied as e:
            print(f"denied: {e}")
            return 1
        who = policy.databases[args.database].ddl_role if c.as_ddl_role else grant.role
        print(f"allowed: {c.kind} on {', '.join(c.tables) or 'no table'}, run as role {who}")
        return 0
    gate = Gate(policy)
    if args.cmd == "query":
        result = gate.query(os.environ.get("DB_SERVER_GATE_TOKEN", ""), args.database, args.sql)
        print(json.dumps(result, indent=2, default=str))
        return 0 if result["ok"] else 1
    httpd = serve(gate, args.host, args.port)
    print(f"db-server-gate on http://{args.host}:{httpd.server_address[1]} (audit: {policy.audit_log})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
