"""keys.py: the acts_for_users flag in the keys file, the hash map and Principal."""

import pytest

from warden.keys import ACTS_FOR_USERS, Key, KeysFile, Principal, digest

DOC = {"service": "bowdler", "prefix": "bdl", "grants": "items:read,items:reveal"}
TOKEN = "bdl_" + "A" * 43


def doc(*keys: dict[str, object]) -> dict[str, object]:
    return DOC | {"keys": list(keys)}


def key(**kw: object) -> dict[str, object]:
    return {"name": "svc", "token": TOKEN, "grants": "*"} | kw


def test_the_flag_defaults_to_false_everywhere() -> None:
    kf = KeysFile.parse(doc(key()))
    assert kf.keys[0].acts_for_users is False
    assert Principal("a", frozenset()).acts_for_users is False
    assert Key("a", TOKEN, "*").acts_for_users is False


def test_the_flag_round_trips_through_the_model() -> None:
    kf = KeysFile.parse(doc(key(acts_for_users=True)))
    assert kf.keys[0].acts_for_users is True
    assert kf.keys[0].doc()[ACTS_FOR_USERS] is True


def test_a_key_without_the_flag_writes_no_field_so_old_files_do_not_change() -> None:
    k = KeysFile.parse(doc(key())).keys[0]
    assert list(k.doc()) == ["name", "token", "grants"]
    rotating = Key("svc", TOKEN, "*", previous="bdl_" + "B" * 43)
    assert list(rotating.doc()) == ["name", "token", "previous", "grants"]  # the 0.3 order, unchanged


def test_the_flag_comes_last_when_set() -> None:
    assert list(Key("svc", TOKEN, "*", acts_for_users=True).doc()) == ["name", "token", "grants", "acts_for_users"]


@pytest.mark.parametrize("bad", ["true", "yes", 1, 0, ["true"]])
def test_a_flag_that_is_not_a_boolean_is_refused(bad: object) -> None:
    document = doc(key(acts_for_users=bad))
    with pytest.raises(ValueError, match="acts_for_users"):
        KeysFile.parse(document)


def test_a_null_flag_means_false() -> None:
    assert KeysFile.parse(doc(key(acts_for_users=None))).keys[0].acts_for_users is False


def test_the_hash_map_carries_the_flag_only_when_true_and_is_otherwise_the_0_3_map() -> None:
    plain = KeysFile.parse(doc(key())).hash_map()
    assert plain == [{"name": "svc", "sha256": digest(TOKEN), "grants": "*"}]  # byte-identical to 0.3
    acting = KeysFile.parse(doc(key(acts_for_users=True))).hash_map()
    assert acting == [{"name": "svc", "sha256": digest(TOKEN), "grants": "*", "acts_for_users": True}]


def test_both_tokens_of_a_rotating_key_carry_the_flag() -> None:
    previous = "bdl_" + "B" * 43
    hm = KeysFile.parse(doc(key(previous=previous, acts_for_users=True))).hash_map()
    assert [e.get("acts_for_users") for e in hm] == [True, True]
    assert {e["sha256"] for e in hm} == {digest(TOKEN), digest(previous)}


def test_the_keys_file_accepts_reveal_in_the_declaration_and_in_a_key() -> None:
    kf = KeysFile.parse(doc(key(grants="items:reveal")))
    assert kf.grants == {"items:read", "items:reveal"}
    assert kf.keys[0].grants == "items:reveal"


def test_a_key_may_not_hold_a_reveal_grant_the_service_did_not_declare() -> None:
    declared_without = DOC | {"grants": "items:read", "keys": [key(grants="items:reveal")]}
    with pytest.raises(ValueError, match="not declared"):
        KeysFile.parse(declared_without)
