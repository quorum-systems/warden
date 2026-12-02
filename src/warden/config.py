"""Settings for the `warden` CLI: where a service's secrets live in Vault and which SOPS rule protects the keys file.

Four settings. Each default is the layout warden always used, so a repo that sets nothing behaves exactly as before.

* `vault_path_template`: flag `--vault-path-template`, env `WARDEN_VAULT_PATH_TEMPLATE`. Default
  `k8s/services/{service}`; `{service}` is the only placeholder and must appear exactly once.
* `vault_mount`: flag `--mount`, env `WARDEN_VAULT_MOUNT`. Default `secret`.
* `sops_path_regex`: flag `--sops-path-regex`, env `WARDEN_SOPS_PATH_REGEX`. Default none: no path check. When set, the
  keys file's path (as given on the command line, POSIX separators) must match it (`re.search`) before warden writes.
* `sops_encrypted_fields`: flag `--sops-encrypted-fields`, env `WARDEN_SOPS_ENCRYPTED_FIELDS`. Default
  `token,previous`: the keys-file fields the `.sops.yaml` rule must come out encrypting.

Precedence, highest first: flag, environment variable, config file, default. The file is `warden.toml` in the working
directory, or the path given with `--config` (which must exist); without `--config` a missing `warden.toml` is simply
absent. Parsing is strict: an unknown key in the file, a value of the wrong type or an invalid value is an error that
names the setting and where it came from, never a silent fallback. An environment variable that is set but empty counts
as unset.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

DEFAULT_VAULT_PATH_TEMPLATE = "k8s/services/{service}"
DEFAULT_VAULT_MOUNT = "secret"
DEFAULT_ENCRYPTED_FIELDS = ("token", "previous")
ALLOWED_ENCRYPTED_FIELDS = frozenset(DEFAULT_ENCRYPTED_FIELDS)
CONFIG_FILE = "warden.toml"
ENV_PREFIX = "WARDEN_"

PLACEHOLDER = "{service}"
# The setting names: the dataclass fields, the file keys, the env suffixes (upper-cased) and the CLI flags (dashed).
VAULT_PATH_TEMPLATE = "vault_path_template"
VAULT_MOUNT = "vault_mount"
SOPS_PATH_REGEX = "sops_path_regex"
SOPS_ENCRYPTED_FIELDS = "sops_encrypted_fields"
SETTINGS = (VAULT_PATH_TEMPLATE, VAULT_MOUNT, SOPS_PATH_REGEX, SOPS_ENCRYPTED_FIELDS)


class ConfigError(ValueError):
    """A setting is missing, mistyped, unknown or invalid. The message names the setting and its source."""


def check_template(template: str) -> str:
    """A Vault path template: `{service}` is the only placeholder and must appear exactly once. Each `/`-separated
    segment may use only letters, digits, `_`, `.` and `-`, and may not start with `-` or `.`: a segment that began with
    `-` would be read by the `vault` CLI as a flag. Also refused: any other brace, `..`, a leading or trailing `/`, an
    empty segment, whitespace, control characters, `?` and `#`. Returns the template."""
    if template.count(PLACEHOLDER) != 1:
        raise ConfigError(f"vault path template {template!r} must contain {PLACEHOLDER} exactly once")
    if "{" in template.replace(PLACEHOLDER, "") or "}" in template.replace(PLACEHOLDER, ""):
        raise ConfigError(f"vault path template {template!r}: {PLACEHOLDER} is the only placeholder")
    _check_path_shape(template, "vault path template")
    _check_segments(template.replace(PLACEHOLDER, _SAMPLE_SERVICE), "vault path template")
    return template


def check_mount(mount: str) -> str:
    """A KV v2 mount: non-empty, segments as for the template (so it can't start with `-` or `.`), no leading or
    trailing `/`. Nested mounts (`team/secret`) are allowed."""
    _check_path_shape(mount, "vault mount")
    _check_segments(mount, "vault mount")
    return mount


# One path segment: letters, digits, `_`, `.` and `-`, not starting with `-` (a flag to the vault CLI) or `.` (`.`,
# `..`, hidden). Checked on the template with `{service}` replaced by a sample name, so it can sit anywhere in it.
_SEGMENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*")
_SAMPLE_SERVICE = "svc"


def _check_segments(value: str, what: str) -> None:
    for segment in value.split("/"):
        if not _SEGMENT.fullmatch(segment):
            raise ConfigError(
                f"{what} {value!r}: each segment may use letters, digits, '_', '.' and '-', "
                "and must not start with '-' or '.'"
            )


def _check_path_shape(value: str, what: str) -> None:
    if not value:
        raise ConfigError(f"{what} is empty")
    if ".." in value:
        raise ConfigError(f"{what} {value!r} must not contain '..'")
    if value.startswith("/") or value.endswith("/") or "//" in value:
        raise ConfigError(f"{what} {value!r} must not start or end with '/' or hold an empty segment")
    if any(c.isspace() or ord(c) < 32 or c == "\\" for c in value):
        raise ConfigError(f"{what} {value!r} must not contain whitespace, control characters or backslashes")


def check_fields(fields: tuple[str, ...]) -> tuple[str, ...]:
    """The keys-file fields the SOPS rule must encrypt: `token` always, optionally `previous`, nothing else (the keys
    file has no other secret). Dropping `token` would turn the check off, so that is refused."""
    if not fields or len(set(fields)) != len(fields):
        raise ConfigError("sops_encrypted_fields must be a non-empty list without repeats")
    if bad := sorted(set(fields) - ALLOWED_ENCRYPTED_FIELDS):
        raise ConfigError(
            f"sops_encrypted_fields: unknown field(s) {', '.join(bad)}; the keys file's secrets are token and previous"
        )
    if "token" not in fields:
        raise ConfigError("sops_encrypted_fields must include token")
    return fields


@dataclass(frozen=True, slots=True)
class Settings:
    vault_path_template: str = DEFAULT_VAULT_PATH_TEMPLATE
    vault_mount: str = DEFAULT_VAULT_MOUNT
    sops_path_regex: str | None = None
    sops_encrypted_fields: tuple[str, ...] = DEFAULT_ENCRYPTED_FIELDS

    def __post_init__(self) -> None:
        check_template(self.vault_path_template)
        check_mount(self.vault_mount)
        check_fields(self.sops_encrypted_fields)
        if self.sops_path_regex is not None:
            try:
                re.compile(self.sops_path_regex)
            except re.error as e:
                raise ConfigError(f"sops_path_regex is not a valid regular expression: {e}") from None


def config_file_in_use(config: Path | None, cwd: Path | None = None, use_file: bool = True) -> Path | None:
    """The config file `load` would read, or None."""
    if not use_file:
        return None
    path = config if config is not None else (cwd or Path.cwd()) / CONFIG_FILE
    return path if config is not None or path.is_file() else None


def vault_root(template: str, service: str) -> str:
    """The Vault path (under the mount) holding one service's secrets."""
    return template.replace(PLACEHOLDER, service)


def _split(value: str) -> tuple[str, ...]:
    return tuple(p.strip() for p in value.split(",") if p.strip())


def _config_file(path: Path) -> str:
    return f"config file {path}"


def _file_values(path: Path) -> dict[str, object]:
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as e:
        raise ConfigError(f"cannot read {_config_file(path)}: {e.strerror}") from None
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{_config_file(path)} is not valid TOML: {e}") from None
    if unknown := sorted(set(raw) - set(SETTINGS)):
        raise ConfigError(f"{_config_file(path)}: unknown key(s) {', '.join(unknown)}; known: {', '.join(SETTINGS)}")
    return dict(raw)


def _coerce(name: str, value: object, source: str) -> object:
    """One value as the setting's type; `source` names where it came from for the error."""
    if name == SOPS_ENCRYPTED_FIELDS:
        if isinstance(value, str):
            return _split(value)
        if isinstance(value, list) and all(isinstance(v, str) for v in value):
            return tuple(value)
        raise ConfigError(f"{name} ({source}) must be a list of strings or a comma-separated string")
    if not isinstance(value, str):
        raise ConfigError(f"{name} ({source}) must be a string")
    return value


def load(
    flags: Mapping[str, str | None] | None = None,
    env: Mapping[str, str] | None = None,
    config: Path | None = None,
    cwd: Path | None = None,
    use_file: bool = True,
) -> Settings:
    """Resolve the settings: flag, then environment, then file, then default.

    `flags` maps a setting name to the value of its command-line flag, or None when the flag was not given. `env` is
    the process environment (pass `os.environ`); only `WARDEN_<SETTING>` names are read. `config` is the explicit
    `--config` path (must exist); without it `warden.toml` in `cwd` is used if present. `use_file=False` ignores any
    file (`--no-config`: for a working directory you don't trust). Raises ConfigError on anything unknown, mistyped
    or invalid."""
    flags, env = flags or {}, env or {}
    if unknown := sorted(set(flags) - set(SETTINGS)):
        raise ConfigError(f"unknown setting(s) in flags: {', '.join(unknown)}")
    path = config if config is not None else (cwd or Path.cwd()) / CONFIG_FILE
    values: dict[str, object] = {}
    if use_file and (config is not None or path.is_file()):
        values = {n: _coerce(n, v, _config_file(path)) for n, v in _file_values(path).items()}
    for name in SETTINGS:
        if raw := env.get(ENV_PREFIX + name.upper()):
            values[name] = _coerce(name, raw, f"environment {ENV_PREFIX + name.upper()}")
        if (flag := flags.get(name)) is not None:
            values[name] = _coerce(name, flag, f"--{name.replace('_', '-')}")
    return Settings(**cast("dict[str, Any]", values))
