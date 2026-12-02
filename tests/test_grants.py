from __future__ import annotations

import pytest

from warden import grants as g

DECLARED = {"moderations:create", "moderations:read"}


def test_star_expands_to_declared() -> None:
    assert g.parse("*", DECLARED) == DECLARED


def test_list_with_spaces() -> None:
    assert g.parse(" moderations:read , moderations:create", DECLARED) == DECLARED


@pytest.mark.parametrize(
    "spec", ["", "moderations", "Moderations:read", "moderations:write", "a:read,", "a:read,,b:read"]
)
def test_bad_format(spec: str) -> None:
    with pytest.raises(ValueError, match="grant"):
        g.parse(spec)


def test_undeclared_grant() -> None:
    with pytest.raises(ValueError, match="not declared"):
        g.parse("locations:read", DECLARED)


# ---- reveal: a distinct action, implied by nothing ---------------------------------------------------------------


def test_the_action_list_is_the_old_five_plus_reveal() -> None:
    assert g.ACTIONS == ("read", "create", "update", "delete", "admin", "reveal")


def test_reveal_is_a_grant_and_distinct_from_read() -> None:
    declared = {"access:read", "access:reveal"}
    assert g.parse("access:reveal", declared) == {"access:reveal"}
    assert g.parse("access:read", declared) == {"access:read"}
    assert "access:reveal" not in g.parse("access:read", declared)
    assert "access:read" not in g.parse("access:reveal", declared)


def test_admin_implies_nothing_so_it_does_not_imply_reveal() -> None:
    declared = {"access:admin", "access:read", "access:reveal"}
    held = g.parse("access:admin", declared)
    assert held == {"access:admin"}  # grants are matched exactly: no hierarchy exists, and reveal is not added to one


def test_a_list_can_hold_reveal_next_to_others() -> None:
    declared = {"access:read", "access:reveal", "access:admin"}
    assert g.parse("access:read, access:reveal", declared) == {"access:read", "access:reveal"}


def test_star_still_means_every_declared_grant_reveal_included() -> None:
    declared = {"access:read", "access:reveal"}
    assert (
        g.parse("*", declared) == declared
    )  # the existing meaning of `*`; a key that must not reveal lists its grants


def test_an_undeclared_reveal_is_still_an_error() -> None:
    with pytest.raises(ValueError, match="not declared"):
        g.parse("access:reveal", {"access:read"})


@pytest.mark.parametrize("grant", ["read", "access:Reveal", "access:revealed", "access:reveal:all", "Access:reveal"])
def test_reveal_follows_the_same_grammar(grant: str) -> None:
    with pytest.raises(ValueError, match="grant"):
        g.check(grant)


def test_every_grant_that_was_valid_is_still_valid_with_the_same_meaning() -> None:
    for action in ("read", "create", "update", "delete", "admin"):
        assert g.check(f"moderations:{action}") == f"moderations:{action}"
        assert g.parse(f"moderations:{action}", {f"moderations:{action}"}) == {f"moderations:{action}"}


def test_the_error_message_lists_reveal() -> None:
    with pytest.raises(ValueError, match="reveal"):
        g.check("access:write")
