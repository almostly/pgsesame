"""Reading Redshift's RLS catalog as Redshift Serverless returned it (2026-12-20)."""

from typing import cast

import pytest

from pgsesame import redshift_rls
from pgsesame.db import Connection
from pgsesame.spec import parse
from pgsesame.state import RsRlsAttachment, State


def _read(**rows) -> State:
    """Return the state read from catalog rows, as a superuser sees them."""
    state = State()
    assert redshift_rls._store(
        {"can_manage": [(True,)], "policies": [], "attached": [], "relations": []}
        | rows,
        state,
    )
    return state


def test_rls_table_is_redshifts_default_alias_and_reads_as_none():
    state = _read(
        policies=[
            (
                "p",
                "rls_table",
                '[{"colname":"g","type":"integer"}]',
                '"rls_table"."g" = 1',
            ),
            ("q", "c", "[]", "CAST(TRUE AS BOOL)"),
        ]
    )
    assert state.rs_rls_policies["p"].alias is None
    assert state.rs_rls_policies["p"].columns == (("g", "integer"),)
    assert state.rs_rls_policies["q"].alias == "c"


def test_is_rls_on_is_char_t_or_f_and_the_conjunction_unpadded():
    # a table on only for datashares is listed too, with is_rls_on 'f'
    state = _read(relations=[("s", "on", "t", "or"), ("s", "shared", "f", "and")])
    assert state.rs_rls_tables == {"s.on": (True, "or"), "s.shared": (False, "and")}


def test_public_is_listed_as_public_public():
    state = _read(attached=[("s", "t", "p", "public", "public")])
    assert state.rs_rls_attachments == {
        RsRlsAttachment(
            policy="p", table="s.t", grantee="public", grantee_type="public"
        )
    }


class _NoViews:
    """A connection to a Redshift without the RLS views."""

    def rows(self, query, params=()):
        """Fail as PostgreSQL does on a missing relation."""
        if "svv_rls_" in query:
            raise RuntimeError('relation "svv_rls_policy" does not exist')
        return [(True,)]


def test_a_database_without_the_rls_views_reads_as_none():
    db = cast(Connection, _NoViews())
    assert redshift_rls.read_policies(db, State()) is None
    with pytest.raises(redshift_rls.RlsError, match="no RLS views"):
        redshift_rls.read(db, State())


def test_a_builtin_grantee_that_is_a_group_is_refused():
    spec = parse(
        {
            "version": 1,
            "engine": "redshift",
            "principals": {"g": {"type": "builtin"}},
            "rls": {
                "policies": {"p": {"using": "true"}},
                "tables": {"s.t": {"attach": {"p": ["g"]}}},
            },
        }
    )
    state = State()
    state.objects["tables"] = {"s.t"}
    problems: list[str] = []
    ops = redshift_rls.plan(spec, state, {}, lambda name: "group", problems, [])
    assert ops == []
    assert problems == [
        "rls.tables.s.t.attach.p: g is a group; Redshift attaches RLS policies "
        "to users and roles only"
    ]
