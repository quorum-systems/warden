"""Where `sync` writes: the default layout is exactly today's, a custom template works, bad ones are refused."""

import hashlib
import json

import pytest
from conftest import FakeVault

from warden import sync
from warden.config import ConfigError
from warden.keys import KeysFile

TOKEN_A = "bdl_" + "A" * 43
TOKEN_OLD = "bdl_" + "O" * 43
TOKEN_B = "bdl_" + "B" * 43


def sha(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()  # independent of warden.keys.digest on purpose


@pytest.fixture
def kf() -> KeysFile:
    return KeysFile.parse(
        {
            "service": "bowdler",
            "prefix": "bdl",
            "grants": "moderations:create,moderations:read",
            "keys": [
                {"name": "marked-words", "token": TOKEN_A, "previous": TOKEN_OLD, "grants": "*"},
                {"name": "reader", "token": TOKEN_B, "grants": "moderations:read"},
            ],
        }
    )


def test_default_plan_is_byte_for_byte_what_0_3_wrote(kf: KeysFile) -> None:
    """The regression guard for the configurable template: paths, payloads and plan lines, spelled out literally."""
    store = FakeVault()
    store.data["k8s/services/bowdler/consumers/gone"] = {"token": "bdl_x"}
    p = sync.plan(kf, store)
    keys_json = json.dumps(
        [
            {"name": "marked-words", "sha256": sha(TOKEN_A), "grants": "*"},
            {"name": "marked-words", "sha256": sha(TOKEN_OLD), "grants": "*"},
            {"name": "reader", "sha256": sha(TOKEN_B), "grants": "moderations:read"},
        ],
        sort_keys=True,
    )
    assert p.writes == {
        "k8s/services/bowdler/keys": {"keys.json": keys_json},
        "k8s/services/bowdler/consumers/marked-words": {"token": TOKEN_A},
        "k8s/services/bowdler/consumers/reader": {"token": TOKEN_B},
    }
    assert p.unchanged == []
    assert p.stale == ["k8s/services/bowdler/consumers/gone"]
    assert p.lines() == [
        "write      k8s/services/bowdler/keys",
        "write      k8s/services/bowdler/consumers/marked-words",
        "write      k8s/services/bowdler/consumers/reader",
        "stale      k8s/services/bowdler/consumers/gone",
    ]


def test_the_default_root_and_an_explicit_default_agree(kf: KeysFile) -> None:
    assert sync.root(kf) == "k8s/services/bowdler"
    implicit = sync.plan(kf, FakeVault())
    explicit = sync.plan(kf, FakeVault(), "k8s/services/{service}")
    assert implicit == explicit


def test_the_default_apply_order_puts_the_service_map_first(kf: KeysFile) -> None:
    store = FakeVault()
    sync.apply(sync.plan(kf, store), store, prune=False)
    assert store.puts[0] == "k8s/services/bowdler/keys"
    assert sorted(store.puts[1:]) == [
        "k8s/services/bowdler/consumers/marked-words",
        "k8s/services/bowdler/consumers/reader",
    ]


def test_a_custom_template_moves_every_path_and_the_stale_scan(kf: KeysFile) -> None:
    store = FakeVault()
    store.data["teams/ops/bowdler/api/consumers/gone"] = {"token": "bdl_x"}
    store.data["k8s/services/bowdler/consumers/untouched"] = {"token": "bdl_y"}  # the old layout is not this plan's
    p = sync.plan(kf, store, "teams/ops/{service}/api")
    assert set(p.writes) == {
        "teams/ops/bowdler/api/keys",
        "teams/ops/bowdler/api/consumers/marked-words",
        "teams/ops/bowdler/api/consumers/reader",
    }
    assert p.stale == ["teams/ops/bowdler/api/consumers/gone"]
    sync.apply(p, store, prune=True)
    assert store.puts[0] == "teams/ops/bowdler/api/keys"
    assert "teams/ops/bowdler/api/consumers/gone" not in store.data
    assert "k8s/services/bowdler/consumers/untouched" in store.data


def test_a_template_may_put_the_service_anywhere_in_the_path(kf: KeysFile) -> None:
    p = sync.plan(kf, FakeVault(), "{service}")
    assert "bowdler/keys" in p.writes
    assert sync.root(kf, "env/prod/{service}/secrets") == "env/prod/bowdler/secrets"


@pytest.mark.parametrize(
    "template",
    ["k8s/services", "{service}/../x", "../{service}", "k8s/{service}/{other}", "/abs/{service}", "a//{service}"],
)
def test_a_bad_template_is_refused_by_plan_before_anything_is_read(kf: KeysFile, template: str) -> None:
    store = FakeVault()
    with pytest.raises(ConfigError):
        sync.plan(kf, store, template)
    assert store.data == {}
    assert store.puts == []
