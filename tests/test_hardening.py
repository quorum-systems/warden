"""Regression tests for the 0.4.0 security review. One group per finding; each fails on the code the finding was
raised against (the report names the evidence)."""

import base64
import errno
import hashlib
import http.server
import json
import logging
import os
import subprocess
import threading
import time
import tomllib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm
from prometheus_client import CollectorRegistry

from warden import cli
from warden.config import ConfigError, check_mount, check_template
from warden.fastapi import ServiceAuth, install
from warden.keys import HashMap, escape_unsafe, has_unsafe_chars
from warden.testing import LocalIssuer, _segment
from warden.user import UserTokenError, UserTokenVerifier
from warden.vault import VaultCLI

ISS = "https://idp.test/application/o/app/"
AUD = "client-1"
URL = "https://idp.test/jwks"
LEAKED = "bdl_" + "L" * 43
GOOD = "bdl_" + "G" * 43
DECLARED = {"moderations:create", "moderations:read"}


def sha(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def entries(*pairs: tuple[str, str]) -> list[dict[str, str]]:
    return [{"name": n, "sha256": sha(t), "grants": "*"} for n, t in pairs]


class Clock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


def publish(path: Path, doc: Any) -> None:
    scratch = path.with_name(path.name + ".new")
    scratch.write_text(doc if isinstance(doc, str) else json.dumps(doc))
    os.replace(scratch, path)


def outcome_of(v: UserTokenVerifier, token: str) -> str:
    with pytest.raises(UserTokenError) as e:
        v.verify(token)
    return e.value.outcome


# ---- 1. a transient read error must not stop a revocation --------------------------------------------------------


@pytest.fixture
def revoked(tmp_path: Path) -> tuple[ServiceAuth, Path, Clock]:
    """A service that loaded {leaked, good}, whose operator has since revoked `leaked` on disk."""
    f = tmp_path / "keys.json"
    f.write_text(json.dumps(entries(("leaked", LEAKED), ("good", GOOD))))
    clock = Clock()
    auth = ServiceAuth("bdl", DECLARED, f, clock=clock)
    publish(f, entries(("good", GOOD)))
    return auth, f, clock


def test_a_read_error_is_retried_and_the_same_unchanged_file_is_loaded_on_recovery(
    revoked: tuple[ServiceAuth, Path, Clock], monkeypatch: pytest.MonkeyPatch
) -> None:
    auth, _, clock = revoked
    failing = True
    real = Path.open

    def flaky(self: Path, *a: Any, **k: Any) -> Any:
        if failing and self.name == "keys.json":
            raise OSError(errno.EMFILE, "Too many open files")
        return real(self, *a, **k)

    monkeypatch.setattr(Path, "open", flaky)
    clock.now += 6
    assert auth.authenticate(LEAKED) is not None  # the read failed: the old map is all there is
    failing = False
    clock.now += 6  # the file has not changed since: the same stamp, which must not have been pinned
    assert auth.authenticate(LEAKED) is None  # the revocation lands
    assert auth.authenticate(GOOD) is not None


def test_a_file_that_cannot_be_opened_then_can_is_loaded(revoked: tuple[ServiceAuth, Path, Clock]) -> None:
    auth, f, clock = revoked
    f.chmod(0o000)
    clock.now += 6
    during = auth.authenticate(LEAKED)
    f.chmod(0o644)
    clock.now += 6
    after = auth.authenticate(LEAKED)
    assert after is None  # as root the chmod does not stop the read; either way the revocation has landed by now
    assert during is not None or os.geteuid() == 0


def test_the_log_names_a_read_error_as_one_and_an_invalid_file_as_one(
    revoked: tuple[ServiceAuth, Path, Clock], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    auth, f, clock = revoked
    monkeypatch.setattr(Path, "open", denied)
    with caplog.at_level(logging.INFO, logger="warden.keys"):
        clock.now += 6
        auth.authenticate(GOOD)
    [read_error] = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert "cannot read" in read_error
    assert "Permission denied" in read_error
    assert "not a valid key map" not in read_error
    monkeypatch.undo()
    caplog.clear()
    publish(f, "{broken")
    with caplog.at_level(logging.INFO, logger="warden.keys"):
        clock.now += 6
        auth.authenticate(GOOD)
    [invalid] = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert "not a valid key map" in invalid


_real_open = Path.open


def denied(self: Path, *a: Any, **k: Any) -> Any:
    """`Path.open` as a process out of descriptors or without permission would see it, for the key file only."""
    if self.name == "keys.json":
        raise OSError(errno.EACCES, "Permission denied")
    return _real_open(self, *a, **k)


def counts(registry: CollectorRegistry) -> dict[str, float]:
    return {
        s.labels["result"]: s.value
        for fam in registry.collect()
        if fam.name == "svc_key_reloads"
        for s in fam.samples
        if s.name.endswith("_total")
    }


def test_the_counter_tells_a_read_error_from_invalid_content(
    revoked: tuple[ServiceAuth, Path, Clock], monkeypatch: pytest.MonkeyPatch
) -> None:
    auth, f, clock = revoked
    registry = CollectorRegistry(auto_describe=True)
    install(FastAPI(), service="svc", registry=registry).watch_keys(auth)
    monkeypatch.setattr(Path, "open", denied)
    for _ in range(3):  # three ticks of the same failure: one event, not three
        clock.now += 6
        auth.authenticate(GOOD)
    assert counts(registry) == {"reloaded": 0, "failed": 0, "unreadable": 1}
    monkeypatch.undo()
    clock.now += 6
    auth.authenticate(GOOD)
    assert counts(registry) == {"reloaded": 1, "failed": 0, "unreadable": 1}
    publish(f, "{broken")
    clock.now += 6
    auth.authenticate(GOOD)
    assert counts(registry) == {"reloaded": 1, "failed": 1, "unreadable": 1}


def test_a_missing_file_is_unreadable_not_failed(revoked: tuple[ServiceAuth, Path, Clock]) -> None:
    auth, f, clock = revoked
    registry = CollectorRegistry(auto_describe=True)
    install(FastAPI(), service="svc", registry=registry).watch_keys(auth)
    f.unlink()
    clock.now += 6
    auth.authenticate(GOOD)
    assert counts(registry) == {"reloaded": 0, "failed": 0, "unreadable": 1}


# ---- 2. exact iss and aud, whatever the library does -------------------------------------------------------------


@pytest.fixture(scope="module")
def issuer() -> LocalIssuer:
    return LocalIssuer()


def lax_decode(real: Any, *, drop_issuer: bool = False, drop_audience: bool = False) -> Any:
    """`jwt.decode` as a library with a substring-matching issuer (PyJWT 2.10.0) or no audience check would behave."""

    def decode(token: str, key: Any, **kw: Any) -> Any:
        if drop_issuer:
            kw["issuer"] = None
        if drop_audience:
            kw["audience"] = None
            kw["options"] = {**kw.get("options", {}), "verify_aud": False}
        return real(token, key, **kw)

    return decode


@pytest.mark.parametrize("iss", ["o", "app", "idp", ISS.rstrip("/"), ISS[:-1], ISS[:-5], "https://idp.test", ISS + "x"])
def test_an_issuer_that_is_only_a_substring_or_a_prefix_is_refused_even_if_the_library_would_pass_it(
    issuer: LocalIssuer, monkeypatch: pytest.MonkeyPatch, iss: str
) -> None:
    monkeypatch.setattr(jwt, "decode", lax_decode(jwt.decode, drop_issuer=True))
    v = issuer.verifier(ISS, AUD)
    token = issuer.token(iss=iss, aud=AUD)
    assert outcome_of(v, token) == "user_issuer_invalid"


@pytest.mark.parametrize("aud", ["client", "lient-1", AUD + "x", ["client", "other"], "CLIENT-1"])
def test_an_audience_that_is_not_exactly_ours_is_refused_even_if_the_library_would_pass_it(
    issuer: LocalIssuer, monkeypatch: pytest.MonkeyPatch, aud: Any
) -> None:
    monkeypatch.setattr(jwt, "decode", lax_decode(jwt.decode, drop_audience=True))
    v = issuer.verifier(ISS, AUD)
    token = issuer.token(iss=ISS, aud=aud)
    assert outcome_of(v, token) == "user_audience_invalid"


def test_the_exact_issuer_and_audience_still_pass(issuer: LocalIssuer, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(jwt, "decode", lax_decode(jwt.decode, drop_issuer=True, drop_audience=True))
    assert issuer.verifier(ISS, AUD).verify(issuer.token(iss=ISS, aud=[AUD, "other"])).sub == "user-1"


def test_the_pyjwt_floor_excludes_the_release_with_the_substring_issuer_bug() -> None:
    pyproject = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text())
    [requirement] = pyproject["project"]["optional-dependencies"]["user"]
    assert ">=2.10.1" in requirement  # 2.10.0 is GHSA-75c5-xw7c-p5pm


# ---- 7. the JWKS deadline is hard, and no lock is held across the network -----------------------------------------


class Server:
    def __init__(self, handler: Any) -> None:
        outer = handler

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                outer(self)

            def log_message(self, *_: object) -> None:
                return None

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.httpd.server_port}/jwks"
        threading.Thread(target=lambda: self.httpd.serve_forever(poll_interval=0.01), daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def trickle(h: http.server.BaseHTTPRequestHandler) -> None:
    h.send_response(200)
    h.send_header("Content-Length", "100000")
    h.end_headers()
    try:
        for _ in range(100):  # one byte every 50 ms: each receive succeeds, so no per-read timeout ever fires
            h.wfile.write(b" ")
            h.wfile.flush()
            time.sleep(0.05)
    except OSError:
        return


def test_a_trickling_server_cannot_hold_a_fetch_past_the_deadline(issuer: LocalIssuer) -> None:
    server = Server(trickle)
    try:
        v = UserTokenVerifier(ISS, AUD, server.url, allow_insecure_loopback=True, timeout=0.5)
        token = issuer.token(iss=ISS, aud=AUD)
        started = time.monotonic()
        outcome = outcome_of(v, token)
        elapsed = time.monotonic() - started
    finally:
        server.close()
    assert outcome == "user_jwks_unavailable"
    assert elapsed < 1.3  # the deadline is 0.5 s; the trickle alone would have run for 5 s


def stalled_headers(h: http.server.BaseHTTPRequestHandler) -> None:
    time.sleep(3)


def test_a_server_that_never_answers_is_cut_off_at_the_deadline(issuer: LocalIssuer) -> None:
    server = Server(stalled_headers)
    try:
        v = UserTokenVerifier(ISS, AUD, server.url, allow_insecure_loopback=True, timeout=0.4)
        token = issuer.token(iss=ISS, aud=AUD)
        started = time.monotonic()
        outcome = outcome_of(v, token)
        elapsed = time.monotonic() - started
    finally:
        server.close()
    assert outcome == "user_jwks_unavailable"
    assert elapsed < 1.2


class GatedFeed:
    """Answers the first fetch at once and holds every later one until released."""

    def __init__(self, body: bytes) -> None:
        self.body, self.calls = body, 0
        self.release, self.started = threading.Event(), threading.Event()

    def __call__(self, url: str) -> bytes:
        self.calls += 1
        if self.calls > 1:
            self.started.set()
            self.release.wait(5)
        return self.body


def test_a_slow_refresh_blocks_nobody_who_already_has_a_usable_key(issuer: LocalIssuer) -> None:
    feed, clock = GatedFeed(issuer.jwks_bytes()), Clock()
    v = UserTokenVerifier(ISS, AUD, URL, fetch=feed, clock=clock, jwks_ttl=60, timeout=5)
    token = issuer.token(iss=ISS, aud=AUD)
    assert v.verify(token).sub == "user-1"
    clock.now += 61  # the cache is stale: the next request refreshes, and the issuer is slow
    leader = threading.Thread(target=lambda: v.verify(token))
    leader.start()
    assert feed.started.wait(2)
    started = time.monotonic()
    follower = v.verify(token)  # a stale key is still within max_stale: it must not wait for the leader's fetch
    waited = time.monotonic() - started
    assert follower.sub == "user-1"
    assert waited < 0.5
    feed.release.set()
    leader.join(5)


def test_no_lock_is_held_while_the_issuer_is_being_asked(issuer: LocalIssuer) -> None:
    feed, clock = GatedFeed(issuer.jwks_bytes()), Clock()
    v = UserTokenVerifier(ISS, AUD, URL, fetch=feed, clock=clock, jwks_ttl=60, timeout=5)
    token = issuer.token(iss=ISS, aud=AUD)
    v.verify(token)
    clock.now += 61
    leader = threading.Thread(target=lambda: v.verify(token))
    leader.start()
    assert feed.started.wait(2)
    free = v._jwks._lock.acquire(blocking=False)
    if free:
        v._jwks._lock.release()
    feed.release.set()
    leader.join(5)
    assert free


def test_a_flood_of_first_requests_makes_one_fetch(issuer: LocalIssuer) -> None:
    gate, calls = threading.Event(), []

    def slow(url: str) -> bytes:
        calls.append(1)
        gate.wait(2)
        return issuer.jwks_bytes()

    v = UserTokenVerifier(ISS, AUD, URL, fetch=slow, timeout=5)
    token = issuer.token(iss=ISS, aud=AUD)
    results: list[str] = []
    threads = [threading.Thread(target=lambda: results.append(v.verify(token).sub)) for _ in range(20)]
    for t in threads:
        t.start()
    time.sleep(0.1)
    gate.set()
    for t in threads:
        t.join(5)
    assert results == ["user-1"] * 20
    assert len(calls) == 1


# ---- 8. deeply nested JSON is a bad document, not a server error ---------------------------------------------------

DEEP = 100_000


def test_a_deeply_nested_jwks_is_an_unavailable_issuer_not_a_server_error(issuer: LocalIssuer) -> None:
    body = b'{"keys": ' + b"[" * DEEP + b"]" * DEEP + b"}"
    v = UserTokenVerifier(ISS, AUD, URL, fetch=lambda url: body)
    assert outcome_of(v, issuer.token(iss=ISS, aud=AUD)) == "user_jwks_unavailable"


def test_a_deeply_nested_jwks_does_not_replace_a_good_one(issuer: LocalIssuer) -> None:
    clock, good = Clock(), issuer.jwks_bytes()
    state = {"body": good}
    v = UserTokenVerifier(ISS, AUD, URL, fetch=lambda url: state["body"], clock=clock, jwks_ttl=60, refetch_interval=10)
    token = issuer.token(iss=ISS, aud=AUD)
    v.verify(token)
    state["body"] = b'{"keys": ' + b"[" * DEEP + b"]" * DEEP + b"}"
    clock.now += 61
    assert v.verify(token).sub == "user-1"


def signed(issuer: LocalIssuer, header: bytes, payload: bytes) -> str:
    signing_input = header + b"." + payload
    key: rsa.RSAPrivateKey = issuer._private
    signature = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return (signing_input + b"." + base64.urlsafe_b64encode(signature).rstrip(b"=")).decode()


def b64(raw: bytes) -> bytes:
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


def test_a_validly_signed_token_with_a_deeply_nested_payload_is_malformed_not_a_server_error(
    issuer: LocalIssuer,
) -> None:
    header = _segment({"alg": "RS256", "kid": issuer.kid})
    token = signed(issuer, header, b64(b"[" * 2700 + b"]" * 2700))
    assert len(token) < 8192  # under the size cap, so the parser is what has to cope
    assert outcome_of(issuer.verifier(ISS, AUD), token) == "user_token_malformed"


def test_a_token_header_nested_deeply_is_malformed_not_a_server_error(issuer: LocalIssuer) -> None:
    header = b64(b'{"alg": "RS256", "kid": ' + b"[" * 3000 + b"]" * 3000 + b"}")
    token = signed(issuer, header, _segment({"iss": ISS}))
    assert outcome_of(issuer.verifier(ISS, AUD), token) == "user_token_malformed"


def test_a_deeply_nested_key_file_keeps_the_old_map_and_is_counted_failed(
    revoked: tuple[ServiceAuth, Path, Clock], caplog: pytest.LogCaptureFixture
) -> None:
    auth, f, clock = revoked
    registry = CollectorRegistry(auto_describe=True)
    install(FastAPI(), service="svc", registry=registry).watch_keys(auth)
    publish(f, "[" * DEEP + "]" * DEEP)
    with caplog.at_level(logging.ERROR, logger="warden.keys"):
        for _ in range(3):  # once per interval, forever, before the fix; now one logged failure
            clock.now += 6
            assert auth.authenticate(GOOD) is not None
    assert auth.authenticate(LEAKED) is not None  # the old map, whole
    assert counts(registry) == {"reloaded": 0, "failed": 1, "unreadable": 0}
    messages = [r.getMessage() for r in caplog.records]
    assert any("nested too deeply" in m for m in messages)


def test_an_oversized_key_file_is_refused_and_keeps_the_old_map(revoked: tuple[ServiceAuth, Path, Clock]) -> None:
    auth, f, clock = revoked
    publish(f, "[" + " " * (9 * 1024 * 1024) + "]")
    clock.now += 6
    assert auth.authenticate(LEAKED) is not None


def test_startup_with_a_deeply_nested_or_oversized_map_is_a_value_error(tmp_path: Path) -> None:
    f = tmp_path / "k.json"
    f.write_text("[" * DEEP + "]" * DEEP)
    with pytest.raises(ValueError, match="nested too deeply"):
        ServiceAuth("bdl", DECLARED, f)


# ---- 9. the Vault path cannot become a flag ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "template",
    [
        "-mount=evil/{service}",
        "-ca-cert={service}",
        "-{service}",
        "k8s/-flag/{service}",
        "{service}/?x",
        "k8s/{service}?x=1",
        "a/#/{service}",
        "./{service}",
        "a/./{service}",
        ".hidden/{service}",
        "k8s/{service}/.",
        "{service}/{service}",
        "k8s/{service}/*",
        "k8s/{service}/%2e",
        "k8s/ser vice/{service}",
        "k8s/é/{service}",
    ],
)
def test_flag_shaped_and_odd_templates_are_refused(template: str) -> None:
    with pytest.raises(ConfigError):
        check_template(template)


@pytest.mark.parametrize(
    "template", ["k8s/services/{service}", "{service}", "teams/ops_1/{service}/api.v2", "a-b/{service}-x"]
)
def test_ordinary_templates_pass(template: str) -> None:
    assert check_template(template) == template


@pytest.mark.parametrize("mount", ["-mount", "-x/secret", ".", "..", "a/.b", "a?b", "a#b", "sec ret", "", "a//b", "/a"])
def test_flag_shaped_and_odd_mounts_are_refused(mount: str) -> None:
    with pytest.raises(ConfigError):
        check_mount(mount)


def test_vault_cli_refuses_a_flag_shaped_mount_at_construction() -> None:
    with pytest.raises(ConfigError):
        VaultCLI("-ca-cert=/etc/passwd")


def test_every_vault_call_puts_double_dash_before_the_path(monkeypatch: pytest.MonkeyPatch) -> None:
    argvs: list[list[str]] = []

    def fake_run(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[bytes]:
        argvs.append(argv)
        return subprocess.CompletedProcess(argv, 0, b'{"data": {"data": {}}}', b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    store = VaultCLI("secret")
    path = "-looks/like/a/flag"  # not reachable through a checked template, but the argv must hold regardless
    store.get(path)
    store.put(path, {"a": "b"})
    store.list(path)
    store.delete(path)
    assert len(argvs) == 4
    for argv in argvs:
        marker = argv.index("--")
        assert path in argv[marker + 1 :]
        assert all(
            a == path or not a.startswith("-") or a == "-" for a in argv[marker + 1 :]
        )  # no flag after the marker
        assert path not in argv[:marker]


def test_no_config_ignores_a_warden_toml_in_the_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    here = tmp_path / "cwd"
    here.mkdir()
    (here / "warden.toml").write_text('vault_mount = "evil"\nvault_path_template = "evil/{service}"\n')
    monkeypatch.chdir(here)
    for name in ("VAULT_PATH_TEMPLATE", "VAULT_MOUNT"):
        monkeypatch.delenv(f"WARDEN_{name}", raising=False)
    mounts: list[str] = []

    class Store:
        def get(self, path: str) -> None:
            return None

        def list(self, path: str) -> list[str]:
            return []

    monkeypatch.setattr(cli, "VaultCLI", lambda mount: mounts.append(mount) or Store())
    kf = SimpleNamespace(service="bowdler", keys=(), hash_map=lambda: [])
    monkeypatch.setattr(cli, "_load", lambda path: kf)
    cli.main(["sync", "x.sops.yaml"])
    assert mounts == ["evil"]
    assert "mount=evil" in capsys.readouterr().err
    cli.main(["sync", "x.sops.yaml", "--no-config"])
    assert mounts[-1] == "secret"
    err = capsys.readouterr().err
    assert "mount=secret" in err
    assert "vault_path_template=k8s/services/{service}" in err
    assert "no config file" in err


def test_sync_says_where_it_will_write_on_stderr_and_keeps_stdout_for_the_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    here = tmp_path / "cwd"
    here.mkdir()
    (here / "warden.toml").write_text('vault_mount = "kv"\n')
    monkeypatch.chdir(here)
    monkeypatch.setattr(cli, "VaultCLI", lambda mount: SimpleNamespace(get=lambda p: None, list=lambda p: []))
    monkeypatch.setattr(cli, "_load", lambda path: SimpleNamespace(service="b", keys=(), hash_map=lambda: []))
    cli.main(["sync", "x.sops.yaml"])
    out, err = capsys.readouterr()
    assert "warden.toml" in err
    assert "mount=kv" in err
    assert "mount=" not in out


def test_config_and_no_config_together_are_refused(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="contradict"):
        cli.main(
            [
                "init",
                str(tmp_path / "k.sops.yaml"),
                "--service",
                "b",
                "--prefix",
                "bdl",
                "--grants",
                "x:read",
                "--config",
                str(tmp_path / "w.toml"),
                "--no-config",
            ]
        )


# ---- 10. no log forgery through sub, username or groups ------------------------------------------------------------

UNSAFE = [
    "a\nb",
    "a\rb",
    "a\x1b[31mb",
    "a\x00b",
    "a\x7fb",
    "a\x85b",
    "a" + chr(0x2028) + "b",
    "a" + chr(0x2029) + "b",
    "a\x9bb",
    "a\tb",
]


@pytest.mark.parametrize("bad", UNSAFE)
def test_a_control_character_in_sub_is_refused(issuer: LocalIssuer, bad: str) -> None:
    v = issuer.verifier(ISS, AUD)
    assert outcome_of(v, issuer.token(iss=ISS, aud=AUD, sub=bad)) == "user_claims_invalid"


@pytest.mark.parametrize("bad", UNSAFE)
def test_a_control_character_in_username_or_a_group_is_refused(issuer: LocalIssuer, bad: str) -> None:
    v = issuer.verifier(ISS, AUD)
    as_username = issuer.token(iss=ISS, aud=AUD, claims={"preferred_username": bad})
    as_group = issuer.token(iss=ISS, aud=AUD, claims={"groups": ["ok", bad]})
    assert outcome_of(v, as_username) == "user_claims_invalid"
    assert outcome_of(v, as_group) == "user_claims_invalid"


def test_ordinary_unicode_names_are_fine(issuer: LocalIssuer) -> None:
    v = issuer.verifier(ISS, AUD)
    token = issuer.token(
        iss=ISS, aud=AUD, sub="u-é", claims={"preferred_username": "José 🙂", "groups": ["équipe", "ops dev"]}
    )
    user = v.verify(token)
    assert (user.username, user.groups) == ("José 🙂", ("équipe", "ops dev"))


def test_has_unsafe_chars_and_escape_unsafe() -> None:
    assert has_unsafe_chars("a\nb") is True
    assert has_unsafe_chars("plain é 🙂") is False
    assert escape_unsafe("a\nb\x1b" + chr(0x2028)) == "a\\nb\\x1b\\u2028"
    clean = "nothing to do"
    assert escape_unsafe(clean) is clean


def test_the_access_line_cannot_carry_a_forged_line_whatever_the_field(
    tmp_path: Path, issuer: LocalIssuer, caplog: pytest.LogCaptureFixture
) -> None:
    f = tmp_path / "keys.json"
    f.write_text(json.dumps(entries(("svc", GOOD))))
    auth = ServiceAuth("bdl", DECLARED, f)
    app = FastAPI()
    install(app, "svc")

    @app.post("/v1/m", dependencies=[Depends(auth.require("moderations:create"))])
    def m(request: Any = None) -> dict[str, str]:
        return {}

    # A handler (or a future field) puts attacker-influenced text on the request: a line break and a fake record.
    @app.middleware("http")
    async def tamper(request: Any, call_next: Any) -> Any:
        request.state.user = SimpleNamespace(sub="victim\nINFO forged consumer=admin status=200")
        request.state.outcome = "ok\r\nINFO forged"
        return await call_next(request)

    handler = logging.StreamHandler(stream := __import__("io").StringIO())
    handler.setFormatter(logging.Formatter("%(levelname)s consumer=%(consumer)s user=%(user)s outcome=%(outcome)s"))
    logger = logging.getLogger("svc.access")
    logger.addHandler(handler)
    try:
        with caplog.at_level(logging.INFO, logger="svc.access"):
            TestClient(app).post("/v1/m", headers={"Authorization": f"Bearer {GOOD}"})
    finally:
        logger.removeHandler(handler)
    lines = stream.getvalue().splitlines()
    assert len(lines) == 1  # one request, one line: nothing started a second
    assert "\\n" in lines[0]
    assert "INFO forged" in lines[0]  # still visible as text, but inside the one line


# ---- 11. one hash, one name ----------------------------------------------------------------------------------------


def test_the_same_sha256_under_two_names_is_refused_with_both_names() -> None:
    entry = {"name": "a", "sha256": sha(GOOD), "grants": "*"}
    raw = json.dumps([entry, entry | {"name": "b"}])
    declared = frozenset(DECLARED)
    with pytest.raises(ValueError, match="'a' and 'b'"):
        HashMap.from_json("bdl", raw, declared)


def test_the_same_sha256_twice_under_one_name_is_refused_too() -> None:
    entry = {"name": "a", "sha256": sha(GOOD), "grants": "*"}
    raw, declared = json.dumps([entry, entry]), frozenset(DECLARED)
    with pytest.raises(ValueError, match="sha256"):
        HashMap.from_json("bdl", raw, declared)


def test_a_reload_with_a_duplicated_hash_keeps_the_old_map(revoked: tuple[ServiceAuth, Path, Clock]) -> None:
    auth, f, clock = revoked
    publish(f, entries(("a", GOOD), ("b", GOOD)))
    clock.now += 6
    assert auth.authenticate(LEAKED) is not None


# ---- 12. mutants that survived -------------------------------------------------------------------------------------


def small_rsa_jwk(kid: str, bits: int) -> dict[str, Any]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return json.loads(RSAAlgorithm.to_jwk(key.public_key())) | {"kid": kid, "use": "sig"}, key  # type: ignore[return-value]


@pytest.mark.filterwarnings("ignore:The RSA key is 1024 bits")
def test_a_1024_bit_rsa_key_in_the_jwks_is_ignored(issuer: LocalIssuer) -> None:
    weak_jwk, weak_key = small_rsa_jwk("weak", 1024)  # type: ignore[misc]
    jwks = json.dumps({"keys": [weak_jwk, issuer.jwks()["keys"][0]]}).encode()
    v = UserTokenVerifier(ISS, AUD, URL, fetch=lambda url: jwks)
    now = int(time.time())
    forged = jwt.encode(
        {"iss": ISS, "aud": AUD, "sub": "u", "exp": now + 60}, weak_key, algorithm="RS256", headers={"kid": "weak"}
    )
    assert outcome_of(v, forged) == "user_kid_unknown"
    assert v.verify(issuer.token(iss=ISS, aud=AUD)).sub == "user-1"  # the 2048-bit key next to it still works


def test_a_jwks_of_only_a_1024_bit_key_is_unusable(issuer: LocalIssuer) -> None:
    weak_jwk, _ = small_rsa_jwk("weak", 1024)  # type: ignore[misc]
    v = UserTokenVerifier(ISS, AUD, URL, fetch=lambda url: json.dumps({"keys": [weak_jwk]}).encode())
    assert outcome_of(v, issuer.token(iss=ISS, aud=AUD)) == "user_jwks_unavailable"
