import hashlib

import pytest

from db_server_gate.check import Denied, check
from db_server_gate.policy import PolicyError, parse

TOKEN = "agent-token"


def doc(**grant_extra):
    grant = {
        "role": "gate_writer",
        "select": {"articles": ["id", "slug", "title", "body"], "lists": ["*"]},
        "insert": ["articles", "lists"],
        "update": {"articles": ["title", "body"]},
        "create_table": "^scratch_[a-z0-9_]+$",
        "alter_add": ["articles"],
        "create_index": ["articles"],
        **grant_extra,
    }
    return {
        "databases": {"content": {"dsn_env": "CONTENT_DSN", "ddl_role": "gate_ddl"}},
        "agents": {"writer": {"token_sha256": hashlib.sha256(TOKEN.encode()).hexdigest(),
                              "databases": {"content": grant}}},
    }


def setup(**grant_extra):
    p = parse(doc(**grant_extra))
    return p.agents["writer"].grants["content"], p.databases["content"]


def ok(sql, **kw):
    g, db = setup(**kw)
    return check(sql, g, db)


def no(sql, why="", **kw):
    g, db = setup(**kw)
    with pytest.raises(Denied) as e:
        check(sql, g, db)
    assert why.lower() in str(e.value).lower(), str(e.value)


ALLOWED = [
    "select id, slug from articles where slug like 'a%' order by id desc limit 10",
    "select a.id, a.title, l.name from articles a join lists l on l.article_id = a.id",
    "select * from lists",
    "select l.* from lists l",
    "select count(*) as n, lower(slug) from articles group by lower(slug) having count(*) > 1 order by n",
    "select id from articles where id in (select l.article_id from lists l where l.kind = 'top')",
    "select id from articles where exists (select 1 from lists l where l.article_id = articles.id)",
    "select x.id from (select id from articles where title is not null) x",
    "select id from articles union select article_id from lists order by id",
    "select case when title is null then 'none' else upper(title) end, coalesce(body, '') from articles",
    "select id::text, slug from public.articles",
    "insert into articles (slug, title) values ('a', lower('B')), ('c', default)",
    "insert into articles (slug) values ('a') on conflict (slug) do nothing returning id",
    "insert into lists default values",
    "update articles set title = 'x', body = body || '!' where id = 3",
    "update articles set title = upper(title) where slug = 'a' returning id, title",
    "create table scratch_notes (id bigserial primary key, article_id int references articles (id), "
    "body text not null check (length(body) > 0), made timestamptz default now())",
    "create table if not exists scratch_tags (name text unique, n int default 0)",
    "insert into scratch_notes (body) values ('x')",
    "select * from scratch_notes",
    "update scratch_notes set body = 'y' where id = 1",
    "alter table articles add column note text default 'x' not null",
    "alter table articles add column if not exists views int, add constraint articles_slug_u unique (slug)",
    "alter table scratch_notes add column extra jsonb",
    "create index concurrently articles_slug_i on articles (lower(slug)) where id > 0",
    "create unique index scratch_notes_i on scratch_notes (body)",
]


@pytest.mark.parametrize("sql", ALLOWED)
def test_allowed(sql):
    assert ok(sql).kind


def test_effects_and_roles():
    assert ok("select id from articles").effect == "read"
    assert ok("insert into lists default values").effect == "change"
    alter = ok("alter table articles add column note text")
    assert alter.effect == "ddl" and alter.as_ddl_role
    assert not ok("alter table scratch_notes add column note text").as_ddl_role
    assert not ok("create table scratch_x (id int)").as_ddl_role


DENIED = [
    # other tables and hidden columns
    ("select * from users", "not allowed"),
    ("select email from users", "not allowed"),
    ("select * from articles", "not every column"),
    ("select a.* from articles a", "not every column"),
    ("select author_email from articles", "author_email"),
    ("select a.author_email from articles a", "author_email"),
    ("select id from articles where author_email like 'a%'", "author_email"),            # leak by row count
    ("select id from articles order by author_email", "author_email"),
    ("select count(*) from articles group by author_email", "author_email"),
    ("select 1 as author_email from articles group by author_email", "author_email"),
    ("select 1 as author_email from articles where author_email = 'x'", "author_email"),
    ("select a from articles a", "not every column"),                                    # whole row
    ("select articles from articles", "not every column"),
    ("select to_jsonb(a) from articles a", "not every column"),
    ("select count(a) from articles a", "not every column"),
    ("select x.author_email from articles as x (id, author_email)", "not supported"),    # renamed columns
    ("select id from articles natural join users", ""),
    ("select l.id from lists l join articles a using (author_email)", "author_email"),
    ("select id from articles a join users u on u.id = a.id", "not allowed"),
    ("select id from articles where id in (select id from users)", "not allowed"),
    ("select (select email from users limit 1)", "not allowed"),
    ("select id from articles union select email from users", "not allowed"),
    ("select t.id from (select * from users) t", "not allowed"),
    # other schemas, catalogs, temp
    ("select * from pg_catalog.pg_shadow", "schema"),
    ("select * from information_schema.tables", "schema"),
    ("select * from pg_user", "not allowed"),
    ("select * from other.lists", "schema"),
    ("select * from otherdb.public.lists", "not supported"),
    ("create temp table scratch_t (id int)", "temporary"),
    # functions
    ("select pg_read_file('/etc/passwd')", "pg_read_file"),
    ("select pg_sleep(100)", "pg_sleep"),
    ("select set_config('role', 'postgres', false)", "set_config"),
    ("select current_setting('server_version')", "current_setting"),
    ("select query_to_xml('select * from users', true, true, '')", "query_to_xml"),
    ("select dblink('x', 'select 1')", "dblink"),
    ("select lo_import('/etc/passwd')", "lo_import"),
    ("select public.lower(slug) from articles", "not allowed"),
    ("select * from generate_series(1, 10)", "not allowed in from"),
    ("select * from lists, lateral (select 1) x", "not supported"),
    ("select id, row_number() over () from articles", "not supported"),
    # statement kinds
    ("drop table articles", "not allowed"),
    ("drop table scratch_notes", "not allowed"),
    ("truncate articles", "not allowed"),
    ("truncate scratch_notes", "not allowed"),
    ("delete from articles where id = 1", "not allowed"),
    ("select id from articles; drop table articles", "exactly one"),
    ("select id from articles; select id from articles", "exactly one"),
    ("set role postgres", "not allowed"),
    ("reset role", "not allowed"),
    ("begin", "not allowed"),
    ("grant all on articles to public", "not allowed"),
    ("copy articles to '/tmp/x'", "not allowed"),
    ("copy users to stdout", "not allowed"),
    ("do $$ begin execute 'drop table articles'; end $$", "not allowed"),
    ("create function f() returns int language sql as 'select 1'", "not allowed"),
    ("create view scratch_v as select * from users", "not allowed"),
    ("create table scratch_copy as select * from users", "not allowed"),
    ("select * into scratch_copy from lists", "not supported"),
    ("explain analyze select * from lists", "not allowed"),
    ("prepare p as select * from users", "not allowed"),
    ("call something()", "not allowed"),
    ("vacuum articles", "not allowed"),
    ("alter role gate_writer superuser", "not allowed"),
    ("with x as (delete from lists returning *) select * from x", "not supported"),
    ("with x as (select * from lists) select * from x", "not supported"),
    ("select id from lists for update", "not supported"),
    ("", "one sql statement"),
    ("select from where", "cannot parse"),
    # insert
    ("insert into users (email) values ('a')", "not allowed"),
    ("insert into articles (slug) select email from users", "values only"),
    ("insert into articles (slug) select slug from articles", "values only"),
    ("insert into articles (slug) values ((select email from users limit 1))", "subqueries"),
    ("insert into articles (slug) values ('a') returning author_email", "author_email"),
    ("insert into articles (slug) values ('a') returning *", "not every column"),
    ("insert into articles (slug) values ('a') on conflict (slug) do update set title = 'x'", "do nothing"),
    ("insert into articles (slug) values (pg_read_file('/etc/passwd'))", "pg_read_file"),
    ("with x as (select 1) insert into lists default values", "not supported"),
    # update
    ("update articles set title = 'x'", "where"),
    ("update articles set slug = 'x' where id = 1", "slug"),
    ("update articles set author_email = 'x' where id = 1", "author_email"),
    ("update articles set title = author_email where id = 1", "author_email"),
    ("update articles set title = 'x' where author_email = 'a'", "author_email"),
    ("update articles set title = (select email from users limit 1) where id = 1", "subqueries"),
    ("update articles set title = 'x' from users where users.id = articles.id", "not supported"),
    ("update lists set name = 'x' where id = 1", "not allowed"),
    ("update users set email = 'x' where id = 1", "not allowed"),
    ("update articles set title = 'x' where id = 1 returning author_email", "author_email"),
    # ddl
    ("create table notes (id int)", "not allowed"),
    ("create table users2 (id int)", "not allowed"),
    ("create table scratch_x (like users including all)", "not allowed here"),
    ("create table scratch_x () inherits (users)", "not supported"),
    ("create table scratch_x (id int references users (id))", "not allowed"),
    ("create table scratch_x (id int references articles (author_email))", "author_email"),
    ("create table scratch_x (id int references articles)", "not every column"),
    ("create table scratch_x (id int references lists (id) on delete cascade)", "cascade"),
    ("create table scratch_x (id int default pg_sleep(1))", "pg_sleep"),
    ("create table scratch_x (id int check (id > (select count(*) from users)))", "subqueries"),
    ("create unlogged table scratch_x (id int)", "temporary and unlogged"),
    ("create table other.scratch_x (id int)", "schema"),
    ("alter table articles drop column title", "only add"),
    ("alter table scratch_notes drop column body", "only add"),
    ("alter table articles alter column title type int", "only add"),
    ("alter table articles rename to old_articles", "not allowed"),
    ("alter table articles owner to gate_writer", "only add"),
    ("alter table articles enable row level security", "only add"),
    ("alter table articles add column x text, drop column title", "only add"),
    ("alter table users add column x text", "not allowed"),
    ("alter table lists add column x text", "not allowed"),
    ("alter table articles add constraint c check (author_email <> 'x')", "author_email"),     # leak by failure
    ("alter table articles add constraint u unique (author_email)", "author_email"),
    ("alter table articles add column g text generated always as (author_email) stored", "author_email"),
    ("alter table articles add constraint f foreign key (id) references users (id)", "not allowed"),
    ("alter sequence articles_id_seq restart", "not allowed"),
    ("alter index articles_slug_i rename to x", "not allowed"),
    ("create index i on users (email)", "not allowed"),
    ("create index i on lists (name)", "not allowed"),
    ("create index i on articles (author_email)", "author_email"),
    ("create index i on articles (lower(author_email))", "author_email"),
    ("create index i on articles (id) where author_email is not null", "author_email"),
    ("create index i on articles (pg_sleep(1))", "pg_sleep"),
    ("drop index articles_slug_i", "not allowed"),
]


@pytest.mark.parametrize("sql,why", DENIED)
def test_denied(sql, why):
    no(sql, why)


def test_delete_is_off_until_granted_and_needs_where():
    no("delete from lists where id = 1", "not allowed")
    assert ok("delete from lists where id = 1", delete=["lists"]).kind == "delete"
    no("delete from lists", "where", delete=["lists"])
    no("delete from lists using users where users.id = lists.id", "not supported", delete=["lists"])
    assert ok("delete from lists", delete=["lists"], where_required=False).kind == "delete"


def test_extra_functions_are_opt_in():
    no("select regexp_replace(slug, 'a', 'b') from articles", "regexp_replace")
    assert ok("select regexp_replace(slug, 'a', 'b') from articles", functions=["regexp_replace"])


def test_unqualified_column_must_be_readable_in_every_table_of_the_query():
    assert ok("select title from articles, lists")                # lists is ["*"], articles lists title
    no("select kind from articles, lists", "alias.column")       # could be articles.kind: say which table
    assert ok("select l.kind from articles a, lists l")
    # inside a subquery a bare name could belong to the outer table: it must be readable there too
    no("select id from articles where exists (select 1 from lists where author_email = 'x')", "author_email")


def test_long_statement_is_refused():
    g, db = setup()
    with pytest.raises(Denied, match="longer"):
        check("select id from articles where slug = '" + "a" * 30000 + "'", g, db)


@pytest.mark.parametrize("change,why", [
    (lambda d: d["agents"]["writer"]["databases"]["content"].update(create_table=".*"), "prefix"),
    (lambda d: d["agents"]["writer"]["databases"]["content"].pop("role"), "role is required"),
    (lambda d: d["agents"]["writer"]["databases"]["content"].update(select={"articles": ["*", "id"]}), "alone"),
    (lambda d: d["agents"]["writer"]["databases"]["content"].update(select={"Articles": ["id"]}), "lower-case"),
    (lambda d: d["agents"]["writer"]["databases"]["content"].update(drop=["articles"]), "unknown key"),
    (lambda d: d["databases"]["content"].update(dsn_env="postgresql://u:p@h/db"), "environment variable"),
    (lambda d: d["databases"]["content"].pop("ddl_role"), "ddl_role"),
    (lambda d: d["agents"]["writer"].update(databases={"nope": {}}), "no database"),
])
def test_a_wrong_policy_does_not_load(change, why):
    d = doc()
    change(d)
    with pytest.raises(PolicyError, match=why):
        parse(d)
