"""warden.config: the four settings, their validation, and flag > env > file > default."""

from pathlib import Path

import pytest

from warden import config
from warden.config import ConfigError, Settings


def toml(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "warden.toml"
    path.write_text(text)
    return path


# ---- defaults are today's behaviour ------------------------------------------------------------------------------


def test_the_defaults_are_the_layout_warden_always_used() -> None:
    s = Settings()
    assert s.vault_path_template == "k8s/services/{service}"
    assert s.vault_mount == "secret"
    assert s.sops_path_regex is None
    assert s.sops_encrypted_fields == ("token", "previous")


def test_load_with_nothing_set_gives_the_defaults(tmp_path: Path) -> None:
    assert config.load({}, {}, None, tmp_path) == Settings()


def test_vault_root_fills_the_placeholder() -> None:
    assert config.vault_root("k8s/services/{service}", "bowdler") == "k8s/services/bowdler"
    assert config.vault_root("{service}/{service}", "a") == "a/a"


# ---- the template ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "template", ["k8s/services/{service}", "{service}", "teams/ops/{service}/api", "a/{service}/b"]
)
def test_good_templates(template: str) -> None:
    assert config.check_template(template) == template


@pytest.mark.parametrize(
    ("template", "message"),
    [
        ("k8s/services", "must contain"),
        ("", "must contain"),
        ("k8s/{svc}", "must contain"),
        ("k8s/{service}/{other}", "only placeholder"),
        ("k8s/{service!r}", "must contain"),
        ("k8s/{service:>5}", "must contain"),
        ("k8s/{{service}}", "only placeholder"),
        ("k8s/{service}}", "only placeholder"),
        ("{service}/../other", r"'\.\.'"),
        ("../{service}", r"'\.\.'"),
        ("a/{service}/..", r"'\.\.'"),
        ("a..b/{service}", r"'\.\.'"),
        ("/abs/{service}", "start or end"),
        ("a/{service}/", "start or end"),
        ("a//{service}", "start or end"),
        ("a b/{service}", "whitespace"),
        ("a/{service}\n", "whitespace"),
        ("a\\{service}", "backslash"),
    ],
)
def test_bad_templates_are_refused(template: str, message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        config.check_template(template)


@pytest.mark.parametrize("mount", ["secret", "kv", "team/secret", "kv-2"])
def test_good_mounts(mount: str) -> None:
    assert config.check_mount(mount) == mount


@pytest.mark.parametrize("mount", ["", "/secret", "secret/", "a//b", "a/../b", "sec ret"])
def test_bad_mounts_are_refused(mount: str) -> None:
    with pytest.raises(ConfigError):
        config.check_mount(mount)


@pytest.mark.parametrize("fields", [("token",), ("token", "previous"), ("previous", "token")])
def test_good_encrypted_fields(fields: tuple[str, ...]) -> None:
    assert config.check_fields(fields) == fields


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ((), "non-empty"),
        (("token", "token"), "repeats"),
        (("previous",), "include token"),
        (("token", "grants"), "unknown field"),
        (("name",), "unknown field"),
    ],
)
def test_bad_encrypted_fields_are_refused(fields: tuple[str, ...], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        config.check_fields(fields)


def test_a_bad_regex_is_refused() -> None:
    with pytest.raises(ConfigError, match="regular expression"):
        Settings(sops_path_regex="(unclosed")


def test_settings_validate_on_construction() -> None:
    with pytest.raises(ConfigError, match="must contain"):
        Settings(vault_path_template="no/placeholder")


# ---- precedence --------------------------------------------------------------------------------------------------


def test_the_file_overrides_the_default(tmp_path: Path) -> None:
    path = toml(tmp_path, 'vault_path_template = "teams/{service}"\nvault_mount = "kv"\n')
    s = config.load({}, {}, None, tmp_path)
    assert (s.vault_path_template, s.vault_mount) == ("teams/{service}", "kv")
    assert config.load({}, {}, path, tmp_path / "elsewhere") == s


def test_env_overrides_the_file(tmp_path: Path) -> None:
    toml(tmp_path, 'vault_mount = "from-file"\nvault_path_template = "file/{service}"\n')
    s = config.load({}, {"WARDEN_VAULT_MOUNT": "from-env"}, None, tmp_path)
    assert (s.vault_mount, s.vault_path_template) == ("from-env", "file/{service}")


def test_a_flag_overrides_env_and_file(tmp_path: Path) -> None:
    toml(tmp_path, 'vault_mount = "from-file"\n')
    env = {"WARDEN_VAULT_MOUNT": "from-env"}
    assert config.load({"vault_mount": "from-flag"}, env, None, tmp_path).vault_mount == "from-flag"
    assert config.load({"vault_mount": None}, env, None, tmp_path).vault_mount == "from-env"
    assert config.load({}, {}, None, tmp_path).vault_mount == "from-file"


def test_an_empty_env_var_counts_as_unset(tmp_path: Path) -> None:
    toml(tmp_path, 'vault_mount = "from-file"\n')
    assert config.load({}, {"WARDEN_VAULT_MOUNT": ""}, None, tmp_path).vault_mount == "from-file"


def test_every_setting_has_the_documented_env_name(tmp_path: Path) -> None:
    env = {
        "WARDEN_VAULT_PATH_TEMPLATE": "x/{service}",
        "WARDEN_VAULT_MOUNT": "kv",
        "WARDEN_SOPS_PATH_REGEX": r"keys\.sops\.yaml$",
        "WARDEN_SOPS_ENCRYPTED_FIELDS": "token, previous",
    }
    s = config.load({}, env, None, tmp_path)
    assert s == Settings("x/{service}", "kv", r"keys\.sops\.yaml$", ("token", "previous"))


def test_fields_may_be_a_toml_list_or_a_comma_string(tmp_path: Path) -> None:
    as_list = toml(tmp_path, 'sops_encrypted_fields = ["token"]\n')
    assert config.load({}, {}, as_list, tmp_path).sops_encrypted_fields == ("token",)
    as_string = toml(tmp_path, 'sops_encrypted_fields = "token,previous"\n')
    assert config.load({}, {}, as_string, tmp_path).sops_encrypted_fields == ("token", "previous")


def test_the_default_file_is_warden_toml_in_the_given_directory(tmp_path: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    toml(tmp_path, 'vault_mount = "here"\n')
    assert config.load({}, {}, None, tmp_path).vault_mount == "here"
    assert config.load({}, {}, None, other).vault_mount == "secret"  # no file there: the default


# ---- strictness --------------------------------------------------------------------------------------------------


def test_an_unknown_key_in_the_file_is_an_error_naming_it(tmp_path: Path) -> None:
    toml(tmp_path, 'vault_mount = "kv"\nvault_mnt = "typo"\n')
    with pytest.raises(ConfigError, match=r"unknown key.*vault_mnt"):
        config.load({}, {}, None, tmp_path)


def test_a_table_is_an_unknown_key(tmp_path: Path) -> None:
    toml(tmp_path, '[vault]\nmount = "kv"\n')
    with pytest.raises(ConfigError, match=r"unknown key.*vault"):
        config.load({}, {}, None, tmp_path)


@pytest.mark.parametrize(
    "line",
    [
        "vault_mount = 5",
        "vault_mount = true",
        "sops_path_regex = [1]",
        "sops_encrypted_fields = [1, 2]",
        "sops_encrypted_fields = 3",
    ],
)
def test_a_value_of_the_wrong_type_is_an_error(tmp_path: Path, line: str) -> None:
    toml(tmp_path, line + "\n")
    with pytest.raises(ConfigError, match="must be"):
        config.load({}, {}, None, tmp_path)


def test_invalid_toml_is_an_error(tmp_path: Path) -> None:
    toml(tmp_path, "vault_mount = = 1\n")
    with pytest.raises(ConfigError, match="not valid TOML"):
        config.load({}, {}, None, tmp_path)


def test_an_explicit_config_that_does_not_exist_is_an_error(tmp_path: Path) -> None:
    missing = tmp_path / "nope.toml"
    with pytest.raises(ConfigError, match="cannot read"):
        config.load({}, {}, missing, tmp_path)


def test_an_invalid_value_from_any_source_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="must contain"):
        config.load({"vault_path_template": "nope"}, {}, None, tmp_path)
    with pytest.raises(ConfigError, match="must contain"):
        config.load({}, {"WARDEN_VAULT_PATH_TEMPLATE": "nope"}, None, tmp_path)
    toml(tmp_path, 'vault_path_template = "nope"\n')
    with pytest.raises(ConfigError, match="must contain"):
        config.load({}, {}, None, tmp_path)


def test_the_error_names_where_the_value_came_from(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="--vault-mount"):
        config.load({"vault_mount": 5}, {}, None, tmp_path)  # type: ignore[dict-item]


def test_an_unknown_flag_name_is_a_programming_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="unknown setting"):
        config.load({"nonsense": "x"}, {}, None, tmp_path)
