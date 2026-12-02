"""warden: manage a service's API keys in its SOPS file and sync them to Vault for ESO.

    warden init    <file> --service bowdler --prefix bdl --grants moderations:create
    warden declare <file> --grants moderations:create,moderations:read   # the service's own grant list
    warden list    <file> [--show]
    warden issue   <file> <name> --grants '*'        # or 'moderations:create,...'
    warden issue   <file> <name> --grants '*' --rotate   # new token; the old one stays accepted as `previous`
    warden issue   <file> <name> --grants '*' --acts-for-users   # this consumer may forward an end user's token
    warden retire  <file> <name>                     # end a rotation: drop `previous`
    warden grants  <file> <name> --grants <spec> [--acts-for-users | --no-acts-for-users]
    warden revoke  <file> <name>
    warden sync    <file> [--apply] [--prune]

Every edit goes through sops, and refuses to run if the repo's .sops.yaml rule for the file wouldn't encrypt tokens.
Tokens are never in argv or on disk decrypted, and print only with `list --show`. `sync` shows the plan and changes
nothing without --apply; --prune also deletes consumers no longer in the file.

Where things live is configurable (flag, then WARDEN_* environment variable, then `warden.toml`, then the default):
--vault-path-template (default k8s/services/{service}), --mount (default secret), --sops-path-regex (default: no
check) and --sops-encrypted-fields (default token,previous). --config names the file; see warden.config.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

from warden import config, sops, sync
from warden import grants as g
from warden.keys import NAME, Key, KeysFile, new_token
from warden.vault import VaultCLI, VaultError

FILE = "file"
GRANTS_HELP = "* or a comma-separated list of <resource>:<action>"


def _load(path: Path) -> KeysFile:
    return KeysFile.parse(sops.decrypt(path))


def _settings(a: argparse.Namespace) -> config.Settings:
    """Flag > environment > warden.toml > default. Only commands that need a setting call this, so a broken config file
    never blocks `list` or `revoke`."""
    flags = {name: getattr(a, name, None) for name in config.SETTINGS}
    explicit, ignore = getattr(a, "config", None), getattr(a, "no_config", False)
    if explicit is not None and ignore:
        raise ValueError("--config and --no-config contradict each other")
    return config.load(flags, os.environ, explicit, use_file=not ignore)


def _config_source(a: argparse.Namespace) -> Path | None:
    return config.config_file_in_use(getattr(a, "config", None), use_file=not getattr(a, "no_config", False))


def _rule(settings: config.Settings) -> sops.Rule:
    return sops.Rule(settings.sops_path_regex, settings.sops_encrypted_fields)


def _save(path: Path, index: int, k: Key, rule: sops.Rule) -> None:
    sops.set_item(path, index, k.doc(), rule)


def _mask(token: str) -> str:
    prefix, _, rest = token.partition("_")
    return f"{prefix}_{rest[:4]}…"


def _settings_flags(*names: str) -> argparse.ArgumentParser:
    """A parent parser holding `--config` and the named setting flags. Defaults stay None so that `warden.config` can
    tell a flag that was not given from one that was."""
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument("--config", type=Path, help="config file (default: ./warden.toml if it exists)")
    parent.add_argument(
        "--no-config", action="store_true", help="ignore warden.toml (use in a working directory you don't trust)"
    )
    flags = {
        config.VAULT_PATH_TEMPLATE: ("Vault path template with {service} (default k8s/services/{service})", None),
        config.VAULT_MOUNT: ("Vault KV v2 mount (default secret)", "--mount"),
        config.SOPS_PATH_REGEX: ("regex the keys file's path must match (default: no check)", None),
        config.SOPS_ENCRYPTED_FIELDS: (
            "fields the SOPS rule must encrypt, comma-separated (default token,previous)",
            None,
        ),
    }
    for name in names:
        help_, flag = flags[name]
        parent.add_argument(flag or "--" + name.replace("_", "-"), dest=name, default=None, help=help_)
    return parent


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="warden", description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sops_flags = _settings_flags(config.SOPS_PATH_REGEX, config.SOPS_ENCRYPTED_FIELDS)
    p = sub.add_parser("init", parents=[sops_flags])
    p.add_argument(FILE, type=Path)
    p.add_argument("--service", required=True)
    p.add_argument("--prefix", required=True)
    p.add_argument("--grants", required=True, help="comma-separated <resource>:<action> the service declares")
    p = sub.add_parser("declare")
    p.add_argument(FILE, type=Path)
    p.add_argument("--grants", required=True)
    p = sub.add_parser("list")
    p.add_argument(FILE, type=Path)
    p.add_argument("--show", action="store_true", help="print full tokens")
    for name in ("issue", "grants"):
        p = sub.add_parser(name, parents=[sops_flags])
        p.add_argument(FILE, type=Path)
        p.add_argument("name")
        p.add_argument("--grants", required=True, help=GRANTS_HELP)
        p.add_argument(
            "--acts-for-users",
            action=argparse.BooleanOptionalAction,
            default=None,
            help="this consumer may forward an end user's token (warden.user); omitted keeps the current value, "
            "false for a new consumer",
        )
        if name == "issue":
            p.add_argument("--rotate", action="store_true", help="replace the token of an existing consumer")
    p = sub.add_parser("revoke")
    p.add_argument(FILE, type=Path)
    p.add_argument("name")
    p = sub.add_parser("retire", parents=[sops_flags])
    p.add_argument(FILE, type=Path)
    p.add_argument("name")
    p = sub.add_parser("sync", parents=[_settings_flags(config.VAULT_MOUNT, config.VAULT_PATH_TEMPLATE)])
    p.add_argument(FILE, type=Path)
    p.add_argument("--apply", action="store_true")
    p.add_argument("--prune", action="store_true")
    a = ap.parse_args(argv)

    try:
        _run(a)
    except (ValueError, VaultError) as e:
        sys.exit(f"warden: {e}")
    except subprocess.CalledProcessError as e:
        # argv holds no secrets; stderr is sops' or vault's own message. stdout may hold plaintext and is never shown.
        err = (e.stderr or b"").decode(errors="replace").strip()
        sys.exit(f"warden: {e.cmd[0]} {e.cmd[1]} failed (exit {e.returncode}): {err}")


def _init(a: argparse.Namespace) -> None:
    if a.file.exists():
        raise ValueError(f"{a.file} exists")
    doc = {"service": a.service, "prefix": a.prefix, "grants": a.grants, "keys": []}
    KeysFile.parse(doc)
    sops.create(a.file, doc, _rule(_settings(a)))
    print(f"Created {a.file}")


def _declare(a: argparse.Namespace, keys: list[Key]) -> None:
    declared = g.parse(a.grants)
    if g.ALL in declared:
        raise ValueError("a service declares its grants by name, not *")
    for k in keys:
        g.parse(k.grants, declared)
    sops.set_field(a.file, "grants", a.grants)
    print(f"Declared {a.grants} in {a.file}. The service's code must declare the same grants.")


def _retire(a: argparse.Namespace, keys: list[Key], by_name: dict[str, int]) -> None:
    if a.name not in by_name or keys[by_name[a.name]].previous is None:
        raise ValueError(f"{a.name!r} isn't mid-rotation")
    # dataclasses.replace returns a Key (mypy strict checks it): Sonar S5655 misreads the call and is suppressed.
    retired = replace(keys[by_name[a.name]], previous=None)  # NOSONAR(S5655)
    _save(a.file, by_name[a.name], retired, _rule(_settings(a)))
    print(f"Retired the previous token of {a.name}. Run `warden sync --apply` to publish.")


def _revoke(a: argparse.Namespace, by_name: dict[str, int]) -> None:
    if a.name not in by_name:
        raise ValueError(f"no consumer {a.name!r}")
    sops.unset_item(a.file, by_name[a.name])
    print(f"Revoked {a.name} in {a.file}. Run `warden sync --apply --prune` to remove it from Vault.")


def _run(a: argparse.Namespace) -> None:
    if a.cmd == "init":
        _init(a)
        return

    kf = _load(a.file)
    keys = list(kf.keys)
    by_name = {k.name: i for i, k in enumerate(keys)}

    if a.cmd == "declare":
        _declare(a, keys)
    elif a.cmd == "retire":
        _retire(a, keys, by_name)
    elif a.cmd == "list":
        _list(keys, a.show)
    elif a.cmd in ("issue", "grants"):
        _edit(a, kf, keys, by_name)
    elif a.cmd == "revoke":
        _revoke(a, by_name)
    elif a.cmd == "sync":
        _sync(kf, _settings(a), _config_source(a), a.apply, a.prune)


def _list(keys: list[Key], show: bool) -> None:
    width = max([4, *(len(k.name) for k in keys)])
    tw = max([5, *(len(k.token) if show else 10 for k in keys)])
    users = any(k.acts_for_users for k in keys)  # the column appears only once a key uses it: old output is unchanged
    print(f"{'NAME':<{width}}  {'TOKEN':<{tw}}  {'ROTATING':<8}  " + ("USERS  " if users else "") + "GRANTS")
    for k in keys:
        token = k.token if show else _mask(k.token)
        users_cell = "yes" if k.acts_for_users else ""
        flag = f"{users_cell:<5}  " if users else ""
        print(f"{k.name:<{width}}  {token:<{tw}}  {'yes' if k.previous else '':<8}  {flag}{k.grants}")


def _edit(a: argparse.Namespace, kf: KeysFile, keys: list[Key], by_name: dict[str, int]) -> None:
    g.parse(a.grants, kf.grants)
    if not NAME.match(a.name):
        raise ValueError("name must be lowercase letters, digits and dashes")
    rule = _rule(_settings(a))
    exists = a.name in by_name
    old = keys[by_name[a.name]] if exists else None
    # Omitted flag: keep what the consumer has, false for a new one. An explicit flag always wins.
    acts = a.acts_for_users if a.acts_for_users is not None else bool(old and old.acts_for_users)
    if a.cmd == "grants":
        if old is None:
            raise ValueError(f"no consumer {a.name!r}")
        edited = replace(old, grants=a.grants, acts_for_users=acts)  # NOSONAR(S5655) a Key; Sonar misreads replace
        _save(a.file, by_name[a.name], edited, rule)
    else:
        key = _issued(a, kf, old, acts)
        _save(a.file, by_name.get(a.name, len(keys)), key, rule)
    print(f"{a.cmd}: {a.name} ({a.grants}) in {a.file}. Run `warden sync` to publish.")


def _issued(a: argparse.Namespace, kf: KeysFile, old: Key | None, acts: bool) -> Key:
    """The new entry for `warden issue`: a first key, or a rotation that keeps the old token as `previous`."""
    if old is not None and not a.rotate:
        raise ValueError(f"{a.name!r} already has a key; pass --rotate to replace it")
    if old is not None and old.previous is not None:
        raise ValueError(f"{a.name!r} is already mid-rotation; `warden retire` it first")
    return Key(a.name, new_token(kf.prefix), a.grants, previous=old.token if old else None, acts_for_users=acts)


def _sync(kf: KeysFile, settings: config.Settings, source: Path | None, do_apply: bool, prune: bool) -> None:
    # Where this will write, before it writes: warden.toml is read from the working directory, and a hostile one could
    # point the sync somewhere else. stderr, so scripts reading the plan on stdout see what they always saw.
    where = f"config file {source}" if source else "no config file"
    print(
        f"warden sync: mount={settings.vault_mount} vault_path_template={settings.vault_path_template} ({where})",
        file=sys.stderr,
    )
    store = VaultCLI(settings.vault_mount)
    plan = sync.plan(kf, store, settings.vault_path_template)
    print("\n".join(plan.lines()) or "nothing to do")
    if not do_apply:
        print("\nPlan only; re-run with --apply to write" + ("" if not plan.stale else ", --prune to delete stale"))
        return
    sync.apply(plan, store, prune=prune)
    print(f"Applied: {len(plan.writes)} written, {len(plan.stale) if prune else 0} deleted.")
