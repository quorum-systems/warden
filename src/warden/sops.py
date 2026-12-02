"""SOPS file access. Plaintext only ever lives in this process and in sops' pipes; nothing is written decrypted."""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from warden.config import DEFAULT_ENCRYPTED_FIELDS


def decrypt(path: Path) -> dict[str, Any]:
    out = subprocess.run(["sops", "decrypt", str(path)], check=True, capture_output=True).stdout
    doc = yaml.safe_load(out)
    if not isinstance(doc, dict):
        raise ValueError(f"{path} doesn't decrypt to a mapping")
    return doc


PROBE = "probe_not_a_token"


@dataclass(frozen=True, slots=True)
class Rule:
    """What warden requires of the repo's SOPS creation rule for a keys file.

    `encrypted_fields` are the keys-file fields the rule must come out encrypting (default `token` and `previous`).
    `path_regex`, when set, must match (`re.search`) the keys file's path as given, in POSIX form, before warden writes
    anything; None skips that check. The rule itself lives in the repo's `.sops.yaml`; warden never reads that file, it
    asks sops what it would do (see `check_rule`)."""

    path_regex: str | None = None
    encrypted_fields: tuple[str, ...] = DEFAULT_ENCRYPTED_FIELDS


DEFAULT_RULE = Rule()


def check_rule(path: Path, rule: Rule = DEFAULT_RULE) -> None:
    """Refuse to write unless `path` matches `rule.path_regex` (if any) and the repo's creation rule for it encrypts
    every field in `rule.encrypted_fields`.

    A broad rule that encrypts only some other fields (a Kubernetes Secret's `data`, say) would leave tokens in the
    clear in a file that still looks encrypted (its MAC is `ENC[...]`). This encrypts a probe to stdout; nothing
    touches disk.
    """
    if rule.path_regex is not None and not re.search(rule.path_regex, path.as_posix()):
        raise ValueError(f"{path} doesn't match the configured sops_path_regex {rule.path_regex!r}")
    probe = {
        "service": "x",
        "grants": "x:read",
        "keys": [{"name": "x", "token": PROBE, "previous": PROBE, "grants": "*"}],
    }
    out = yaml.safe_load(_encrypt(path, probe))
    item = out["keys"][0]
    if missed := [f for f in rule.encrypted_fields if not str(item[f]).startswith("ENC[")]:
        raise ValueError(
            f"the .sops.yaml rule matching {path} doesn't encrypt `{missed[0]}`; add a rule for the keys file above "
            "any broader rule (first match wins)"
        )


def _encrypt(path: Path, doc: dict[str, Any]) -> bytes:
    return subprocess.run(
        [
            "sops",
            "encrypt",
            "--filename-override",
            str(path.resolve()),
            "--input-type",
            "yaml",
            "--output-type",
            "yaml",
            "/dev/stdin",
        ],
        input=yaml.safe_dump(doc, sort_keys=False).encode(),
        check=True,
        capture_output=True,
        cwd=path.resolve().parent,
    ).stdout


def set_item(path: Path, index: int, value: dict[str, Any], rule: Rule = DEFAULT_RULE) -> None:
    """Set `keys[index]` (index == len appends) through `sops set`, value on stdin so tokens never reach argv."""
    check_rule(path, rule)
    subprocess.run(
        ["sops", "set", "--value-stdin", str(path.resolve()), f'["keys"][{index}]'],
        input=json.dumps(value).encode(),
        check=True,
        capture_output=True,
        cwd=path.resolve().parent,
    )


def set_field(path: Path, key: str, value: str) -> None:
    """Set a top-level string field (not a token)."""
    subprocess.run(
        ["sops", "set", "--value-stdin", str(path.resolve()), f'["{key}"]'],
        input=json.dumps(value).encode(),
        check=True,
        capture_output=True,
        cwd=path.resolve().parent,
    )


def unset_item(path: Path, index: int) -> None:
    subprocess.run(
        ["sops", "unset", str(path.resolve()), f'["keys"][{index}]'],
        check=True,
        capture_output=True,
        cwd=path.resolve().parent,
    )


def create(path: Path, doc: dict[str, Any], rule: Rule = DEFAULT_RULE) -> None:
    """Encrypt a new file with the repo's creation rules for `path` (found from the file's directory)."""
    check_rule(path, rule)
    path.write_bytes(_encrypt(path, doc))
