"""The CLI on a real SOPS file: tokens encrypted at rest, names and grants readable, edits round-trip."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from conftest import FakeVault

from warden import cli, sops, sync
from warden.keys import HashMap, KeysFile, digest


def file(repo: Path) -> Path:
    f = repo / "service-keys.sops.yaml"
    cli.main(
        ["init", str(f), "--service", "bowdler", "--prefix", "bdl", "--grants", "moderations:create,moderations:read"]
    )
    return f


def test_issue_encrypts_token_only(repo: Path) -> None:
    f = file(repo)
    cli.main(["issue", str(f), "marked-words", "--grants", "*"])
    raw = yaml.safe_load(f.read_text())
    assert raw["keys"][0]["name"] == "marked-words"
    assert raw["keys"][0]["grants"] == "*"
    assert raw["keys"][0]["token"].startswith("ENC[")
    kf = KeysFile.parse(sops.decrypt(f))
    assert kf.keys[0].token.startswith("bdl_")
    assert len(kf.keys[0].token) == 4 + 43


def test_list_masks_unless_show(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = file(repo)
    cli.main(["issue", str(f), "marked-words", "--grants", "moderations:create"])
    token = KeysFile.parse(sops.decrypt(f)).keys[0].token
    capsys.readouterr()
    cli.main(["list", str(f)])
    out = capsys.readouterr().out
    assert "marked-words" in out
    assert "moderations:create" in out
    assert token not in out
    cli.main(["list", str(f), "--show"])
    assert token in capsys.readouterr().out


def test_rotation_keeps_previous_until_retired(repo: Path) -> None:
    f = file(repo)
    cli.main(["issue", str(f), "mw", "--grants", "*"])
    old = KeysFile.parse(sops.decrypt(f)).keys[0].token
    with pytest.raises(SystemExit, match="--rotate"):
        cli.main(["issue", str(f), "mw", "--grants", "*"])
    cli.main(["issue", str(f), "mw", "--grants", "*", "--rotate"])
    k = KeysFile.parse(sops.decrypt(f)).keys[0]
    assert k.token != old
    assert k.previous == old
    assert yaml.safe_load(f.read_text())["keys"][0]["previous"].startswith("ENC[")
    assert len(KeysFile.parse(sops.decrypt(f)).hash_map()) == 2
    with pytest.raises(SystemExit, match="mid-rotation"):
        cli.main(["issue", str(f), "mw", "--grants", "*", "--rotate"])
    cli.main(["retire", str(f), "mw"])
    k = KeysFile.parse(sops.decrypt(f)).keys[0]
    assert k.previous is None
    assert len(KeysFile.parse(sops.decrypt(f)).hash_map()) == 1


def test_refuses_a_rule_that_leaves_tokens_plaintext(repo: Path) -> None:
    rules = (repo / ".sops.yaml").read_text().replace("^(token|previous)$", "^(data|stringData)$")
    (repo / ".sops.yaml").write_text(rules)
    f = repo / "service-keys.sops.yaml"
    with pytest.raises(SystemExit, match="doesn't encrypt"):
        cli.main(["init", str(f), "--service", "bowdler", "--prefix", "bdl", "--grants", "moderations:create"])
    assert not f.exists()


def test_undeclared_grant_rejected_at_issue(repo: Path) -> None:
    f = file(repo)
    with pytest.raises(SystemExit, match="not declared"):
        cli.main(["issue", str(f), "a", "--grants", "x:read"])


def test_declare(repo: Path) -> None:
    f = file(repo)
    cli.main(["issue", str(f), "a", "--grants", "moderations:read"])
    with pytest.raises(SystemExit, match="not declared"):
        cli.main(["declare", str(f), "--grants", "moderations:create"])
    cli.main(["declare", str(f), "--grants", "moderations:read,moderations:delete"])
    assert KeysFile.parse(sops.decrypt(f)).grants == {"moderations:read", "moderations:delete"}


def test_grants_and_revoke(repo: Path) -> None:
    f = file(repo)
    cli.main(["issue", str(f), "a", "--grants", "*"])
    cli.main(["issue", str(f), "b", "--grants", "*"])
    cli.main(["grants", str(f), "a", "--grants", "moderations:read"])
    cli.main(["revoke", str(f), "b"])
    kf = KeysFile.parse(sops.decrypt(f))
    assert [(k.name, k.grants) for k in kf.keys] == [("a", "moderations:read")]


def test_bad_grants_rejected(repo: Path) -> None:
    f = file(repo)
    with pytest.raises(SystemExit, match="grant"):
        cli.main(["issue", str(f), "a", "--grants", "everything"])


def test_sync_plan_apply_prune(repo: Path) -> None:
    f = file(repo)
    cli.main(["issue", str(f), "a", "--grants", "*"])
    cli.main(["issue", str(f), "b", "--grants", "*"])
    kf = KeysFile.parse(sops.decrypt(f))
    v = FakeVault()
    v.data["k8s/services/bowdler/consumers/gone"] = {"token": "bdl_x"}
    p = sync.plan(kf, v)
    assert set(p.writes) == {
        "k8s/services/bowdler/keys",
        "k8s/services/bowdler/consumers/a",
        "k8s/services/bowdler/consumers/b",
    }
    assert p.stale == ["k8s/services/bowdler/consumers/gone"]
    assert all("bdl_" not in line for line in p.lines())
    sync.apply(p, v, prune=False)
    assert "k8s/services/bowdler/consumers/gone" in v.data
    p = sync.plan(kf, v)
    assert not p.writes
    sync.apply(p, v, prune=True)
    assert "k8s/services/bowdler/consumers/gone" not in v.data
    hm = HashMap.from_json("bdl", v.data["k8s/services/bowdler/keys"]["keys.json"], frozenset({"moderations:create"}))
    assert hm.names == {"a", "b"}
    assert v.puts[0] == "k8s/services/bowdler/keys"  # the service learns a hash before the consumer gets the token
    assert v.data["k8s/services/bowdler/consumers/a"]["token"] == kf.keys[0].token
    assert digest(kf.keys[0].token) in v.data["k8s/services/bowdler/keys"]["keys.json"]


# ---- acts_for_users through the CLI -------------------------------------------------------------------------------


def keys_of(f: Path) -> dict[str, bool]:
    return {k.name: k.acts_for_users for k in KeysFile.parse(sops.decrypt(f)).keys}


def test_issue_can_set_the_flag_and_it_is_readable_in_the_file(repo: Path) -> None:
    f = file(repo)
    cli.main(["issue", str(f), "svc", "--grants", "*", "--acts-for-users"])
    cli.main(["issue", str(f), "plain", "--grants", "*"])
    assert keys_of(f) == {"svc": True, "plain": False}
    raw = yaml.safe_load(f.read_text())["keys"]
    assert raw[0]["acts_for_users"] is True  # plain in the file, so a diff shows who may forward users
    assert "acts_for_users" not in raw[1]  # a key that doesn't use it has no field: old files stay as they were


def test_rotate_keeps_the_flag_unless_told_otherwise(repo: Path) -> None:
    f = file(repo)
    cli.main(["issue", str(f), "svc", "--grants", "*", "--acts-for-users"])
    cli.main(["issue", str(f), "svc", "--grants", "*", "--rotate"])
    assert keys_of(f) == {"svc": True}
    cli.main(["retire", str(f), "svc"])
    assert keys_of(f) == {"svc": True}  # retire rewrites the entry and must not drop the flag
    cli.main(["issue", str(f), "svc", "--grants", "*", "--rotate", "--no-acts-for-users"])
    assert keys_of(f) == {"svc": False}


def test_grants_can_set_clear_and_preserve_the_flag(repo: Path) -> None:
    f = file(repo)
    cli.main(["issue", str(f), "svc", "--grants", "*"])
    cli.main(["grants", str(f), "svc", "--grants", "moderations:read", "--acts-for-users"])
    assert keys_of(f) == {"svc": True}
    cli.main(["grants", str(f), "svc", "--grants", "moderations:create"])  # no flag given: unchanged
    assert keys_of(f) == {"svc": True}
    cli.main(["grants", str(f), "svc", "--grants", "moderations:create", "--no-acts-for-users"])
    assert keys_of(f) == {"svc": False}


def test_a_hand_edited_file_with_the_flag_survives_other_edits(repo: Path) -> None:
    f = file(repo)
    cli.main(["issue", str(f), "a", "--grants", "*", "--acts-for-users"])
    cli.main(["issue", str(f), "b", "--grants", "*"])
    cli.main(["grants", str(f), "b", "--grants", "moderations:read"])
    cli.main(["declare", str(f), "--grants", "moderations:create,moderations:read"])
    assert keys_of(f) == {"a": True, "b": False}


def test_list_shows_a_users_column_only_when_a_key_uses_it(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = file(repo)
    cli.main(["issue", str(f), "plain", "--grants", "*"])
    capsys.readouterr()
    cli.main(["list", str(f)])
    before = capsys.readouterr().out
    assert "USERS" not in before
    cli.main(["issue", str(f), "svc", "--grants", "*", "--acts-for-users"])
    capsys.readouterr()
    cli.main(["list", str(f)])
    after = capsys.readouterr().out.splitlines()
    assert "USERS" in after[0]
    assert (
        next(line for line in after if line.startswith("svc")).split()[2] == "yes"
    )  # name, token, then USERS (ROTATING is blank), grants


def test_sync_carries_the_flag_into_the_hash_map_and_nothing_else_changes(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    f = file(repo)
    cli.main(["issue", str(f), "svc", "--grants", "*", "--acts-for-users"])
    cli.main(["issue", str(f), "plain", "--grants", "moderations:read"])
    kf = KeysFile.parse(sops.decrypt(f))
    v = FakeVault()
    sync.apply(sync.plan(kf, v), v, prune=False)
    entries = json.loads(v.data["k8s/services/bowdler/keys"]["keys.json"])
    assert {e["name"]: e.get("acts_for_users") for e in entries} == {"svc": True, "plain": None}
    plain = next(e for e in entries if e["name"] == "plain")
    assert set(plain) == {"name", "sha256", "grants"}  # exactly the 0.3 shape
    hm = HashMap.from_json("bdl", v.data["k8s/services/bowdler/keys"]["keys.json"], kf.grants)
    assert hm.principal(kf.keys[0].token) is not None


# ---- configurable paths and the SOPS rule through the CLI ----------------------------------------------------------


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """No WARDEN_* variables and no warden.toml in the working directory."""
    for name in ("VAULT_PATH_TEMPLATE", "VAULT_MOUNT", "SOPS_PATH_REGEX", "SOPS_ENCRYPTED_FIELDS"):
        monkeypatch.delenv(f"WARDEN_{name}", raising=False)
    here = tmp_path / "cwd"
    here.mkdir()
    monkeypatch.chdir(here)
    return here


def fake_store(monkeypatch: pytest.MonkeyPatch) -> tuple[FakeVault, list[str]]:
    v, mounts = FakeVault(), []
    monkeypatch.setattr(cli, "VaultCLI", lambda mount: mounts.append(mount) or v)
    return v, mounts


def test_sync_defaults_to_the_old_mount_and_paths(repo: Path, clean_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = file(repo)
    cli.main(["issue", str(f), "a", "--grants", "*"])
    v, mounts = fake_store(monkeypatch)
    cli.main(["sync", str(f), "--apply"])
    assert mounts == ["secret"]
    assert sorted(v.data) == ["k8s/services/bowdler/consumers/a", "k8s/services/bowdler/keys"]


def test_sync_flags_set_the_mount_and_the_template(
    repo: Path, clean_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    f = file(repo)
    cli.main(["issue", str(f), "a", "--grants", "*"])
    v, mounts = fake_store(monkeypatch)
    cli.main(["sync", str(f), "--apply", "--mount", "kv", "--vault-path-template", "teams/{service}/api"])
    assert mounts == ["kv"]
    assert sorted(v.data) == ["teams/bowdler/api/consumers/a", "teams/bowdler/api/keys"]


def test_sync_reads_env_and_the_config_file_and_flag_wins(
    repo: Path, clean_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    f = file(repo)
    cli.main(["issue", str(f), "a", "--grants", "*"])
    (clean_env / "warden.toml").write_text('vault_mount = "from-file"\nvault_path_template = "file/{service}"\n')
    _, mounts = fake_store(monkeypatch)
    cli.main(["sync", str(f)])
    assert mounts == ["from-file"]
    assert "write      file/bowdler/keys" in capsys.readouterr().out
    monkeypatch.setenv("WARDEN_VAULT_MOUNT", "from-env")
    cli.main(["sync", str(f)])
    assert mounts[-1] == "from-env"
    cli.main(["sync", str(f), "--mount", "from-flag"])
    assert mounts[-1] == "from-flag"
    explicit = clean_env / "other.toml"
    explicit.write_text('vault_mount = "explicit"\n')
    monkeypatch.delenv("WARDEN_VAULT_MOUNT")
    cli.main(["sync", str(f), "--config", str(explicit)])
    assert mounts[-1] == "explicit"


def test_sync_refuses_a_bad_template_and_writes_nothing(
    repo: Path, clean_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    f = file(repo)
    cli.main(["issue", str(f), "a", "--grants", "*"])
    v, _ = fake_store(monkeypatch)
    for bad in ("k8s/services", "k8s/{service}/../x"):
        with pytest.raises(SystemExit, match="vault path template"):
            cli.main(["sync", str(f), "--apply", "--vault-path-template", bad])
    assert v.data == {}


def test_a_config_file_with_an_unknown_key_stops_the_command(repo: Path, clean_env: Path) -> None:
    f = file(repo)
    (clean_env / "warden.toml").write_text('vault_mont = "kv"\n')
    with pytest.raises(SystemExit, match="unknown key"):
        cli.main(["sync", str(f)])
    cli.main(["list", str(f)])  # a command that needs no setting is not blocked by the file


def test_sops_path_regex_is_enforced_when_set(repo: Path, clean_env: Path) -> None:
    ok = repo / "service-keys.sops.yaml"
    args = ["--service", "bowdler", "--prefix", "bdl", "--grants", "moderations:create"]
    with pytest.raises(SystemExit, match="sops_path_regex"):
        cli.main(["init", str(ok), *args, "--sops-path-regex", r"^secrets/.*\.sops\.yaml$"])
    assert not ok.exists()
    cli.main(["init", str(ok), *args, "--sops-path-regex", r"service-keys\.sops\.yaml$"])
    assert ok.exists()


def test_sops_path_regex_from_env_and_flag_precedence(
    repo: Path, clean_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = repo / "service-keys.sops.yaml"
    args = ["--service", "bowdler", "--prefix", "bdl", "--grants", "moderations:create"]
    monkeypatch.setenv("WARDEN_SOPS_PATH_REGEX", "^never-matches$")
    with pytest.raises(SystemExit, match="sops_path_regex"):
        cli.main(["init", str(target), *args])
    cli.main(["init", str(target), *args, "--sops-path-regex", "service-keys"])  # the flag beats the environment
    assert target.exists()


def test_encrypted_fields_default_requires_previous_too_and_can_be_relaxed_to_token(
    repo: Path, clean_env: Path
) -> None:
    (repo / ".sops.yaml").write_text(
        (repo / ".sops.yaml").read_text().replace("^(token|previous)$", "^token$")  # a rule that encrypts only `token`
    )
    target = repo / "service-keys.sops.yaml"
    args = ["--service", "bowdler", "--prefix", "bdl", "--grants", "moderations:create"]
    with pytest.raises(SystemExit, match="doesn't encrypt `previous`"):
        cli.main(["init", str(target), *args])
    cli.main(["init", str(target), *args, "--sops-encrypted-fields", "token"])
    assert target.exists()


def test_encrypted_fields_cannot_drop_token(repo: Path, clean_env: Path) -> None:
    target = repo / "service-keys.sops.yaml"
    with pytest.raises(SystemExit, match="include token"):
        cli.main(
            [
                "init",
                str(target),
                "--service",
                "b",
                "--prefix",
                "bdl",
                "--grants",
                "x:read",
                "--sops-encrypted-fields",
                "previous",
            ]
        )
