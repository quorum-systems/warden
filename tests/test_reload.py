"""ServiceAuth reloads its key map when the file changes: new and removed keys, a bad file, a symlink swap."""

import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Annotated, Any

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry

from warden.fastapi import ServiceAuth, install
from warden.keys import Principal, digest

OLD = "bdl_" + "A" * 43
NEW = "bdl_" + "B" * 43
KEEP = "bdl_" + "C" * 43
DECLARED = {"moderations:create", "moderations:read"}


class Clock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now

    def tick(self, seconds: float = 6) -> None:
        self.now += seconds


def entries(*pairs: tuple[str, str]) -> list[dict[str, str]]:
    return [{"name": name, "sha256": digest(token), "grants": "*"} for name, token in pairs]


def publish(path: Path, doc: Any) -> None:
    """Replace the file the way a mounted Secret is updated: write elsewhere, then rename over it (a new inode)."""
    scratch = path.with_name(path.name + ".new")
    scratch.write_text(doc if isinstance(doc, str) else json.dumps(doc))
    os.replace(scratch, path)


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def keys_file(tmp_path: Path) -> Path:
    f = tmp_path / "keys.json"
    f.write_text(json.dumps(entries(("old", OLD), ("keep", KEEP))))
    return f


def make_client(auth: ServiceAuth) -> TestClient:
    app = FastAPI()

    @app.post("/m")
    def create(who: Annotated[Principal, Depends(auth.require("moderations:create"))]) -> dict[str, str]:
        return {"name": who.name}

    return TestClient(app)


def status(client: TestClient, token: str) -> int:
    return client.post("/m", headers={"Authorization": f"Bearer {token}"}).status_code


def statuses(client: TestClient, *tokens: str) -> tuple[int, ...]:
    """One status per token, in order: lets a test assert several answers with a single call."""
    return tuple(status(client, t) for t in tokens)


# ---- the common case --------------------------------------------------------------------------------------------


def test_a_changed_file_is_picked_up_without_a_restart(keys_file: Path, clock: Clock) -> None:
    auth = ServiceAuth("bdl", DECLARED, keys_file, clock=clock)
    c = make_client(auth)
    assert statuses(c, OLD, NEW) == (200, 401)
    publish(keys_file, entries(("new", NEW), ("keep", KEEP)))
    clock.tick()
    assert statuses(c, NEW, OLD, KEEP) == (200, 401, 200)  # new in, removed out, kept stays


def test_the_file_is_checked_at_most_once_per_interval(keys_file: Path, clock: Clock) -> None:
    auth = ServiceAuth("bdl", DECLARED, keys_file, reload_interval=10, clock=clock)
    c = make_client(auth)
    publish(keys_file, entries(("new", NEW)))
    clock.tick(9)
    assert status(c, NEW) == 401  # inside the interval: not looked at yet
    clock.tick(2)
    assert status(c, NEW) == 200


def test_an_unchanged_file_is_not_reread(keys_file: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch) -> None:
    auth = ServiceAuth("bdl", DECLARED, keys_file, clock=clock)
    reads: list[int] = []
    real = Path.read_text
    monkeypatch.setattr(Path, "read_text", lambda self, *a, **k: reads.append(1) or real(self, *a, **k))
    c = make_client(auth)
    for _ in range(5):
        clock.tick()
        assert status(c, OLD) == 200
    assert reads == []


def test_interval_zero_turns_reload_off(keys_file: Path, clock: Clock) -> None:
    auth = ServiceAuth("bdl", DECLARED, keys_file, reload_interval=0, clock=clock)
    c = make_client(auth)
    publish(keys_file, entries(("new", NEW)))
    clock.tick(10_000)
    assert statuses(c, NEW, OLD) == (401, 200)
    assert auth.reload_now() is True  # an explicit check still works
    assert status(c, NEW) == 200


def test_a_negative_interval_is_an_error(keys_file: Path) -> None:
    with pytest.raises(ValueError, match="reload_interval"):
        ServiceAuth("bdl", DECLARED, keys_file, reload_interval=-1)


def test_the_default_interval_is_five_seconds(keys_file: Path, clock: Clock) -> None:
    auth = ServiceAuth("bdl", DECLARED, keys_file, clock=clock)
    c = make_client(auth)
    publish(keys_file, entries(("new", NEW)))
    clock.tick(4.9)
    assert status(c, NEW) == 401
    clock.tick(0.2)
    assert status(c, NEW) == 200


def test_startup_still_fails_on_a_bad_or_missing_file(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(ValueError, match="Expecting"):
        ServiceAuth("bdl", DECLARED, bad)
    with pytest.raises(FileNotFoundError):
        ServiceAuth("bdl", DECLARED, tmp_path / "absent.json")


# ---- a bad file never empties or replaces the map ---------------------------------------------------------------


@pytest.mark.parametrize(
    "broken",
    [
        "",
        "{not json",
        '{"name": "x"}',
        "[1, 2]",
        json.dumps([{"name": "x", "sha256": "short", "grants": "*"}]),
        json.dumps([{"name": "x", "sha256": digest(NEW), "grants": "locations:read"}]),
        json.dumps([{"name": "x", "sha256": digest(NEW), "grants": "*", "acts_for_users": "true"}]),
        json.dumps([{"name": "Bad Name", "sha256": digest(NEW), "grants": "*"}]),
    ],
)
def test_a_file_that_does_not_validate_keeps_the_old_map(keys_file: Path, clock: Clock, broken: str) -> None:
    auth = ServiceAuth("bdl", DECLARED, keys_file, clock=clock)
    c = make_client(auth)
    publish(keys_file, broken)
    clock.tick()
    assert statuses(c, OLD, KEEP, NEW) == (200, 200, 401)  # never open, never empty


def test_undecodable_bytes_keep_the_old_map(keys_file: Path, clock: Clock) -> None:
    auth = ServiceAuth("bdl", DECLARED, keys_file, clock=clock)
    c = make_client(auth)
    keys_file.write_bytes(b"\xff\xfe\x00[")
    clock.tick()
    assert status(c, OLD) == 200


def test_a_vanished_file_keeps_the_old_map_and_recovers(keys_file: Path, clock: Clock) -> None:
    auth = ServiceAuth("bdl", DECLARED, keys_file, clock=clock)
    c = make_client(auth)
    keys_file.unlink()
    clock.tick()
    assert status(c, OLD) == 200
    publish(keys_file, entries(("new", NEW)))
    clock.tick()
    assert statuses(c, NEW, OLD) == (200, 401)


def test_a_bad_file_is_logged_once_not_every_tick_and_a_fixed_one_recovers(
    keys_file: Path, clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    auth = ServiceAuth("bdl", DECLARED, keys_file, clock=clock)
    c = make_client(auth)
    with caplog.at_level(logging.INFO, logger="warden.keys"):
        publish(keys_file, "{broken")
        for _ in range(4):
            clock.tick()
            status(c, OLD)
        errors = [r for r in caplog.records if r.levelno == logging.ERROR]
        publish(keys_file, entries(("new", NEW)))
        clock.tick()
        status(c, NEW)
    assert len(errors) == 1
    assert "previous map stays in force" in errors[0].getMessage()
    assert any("reloaded" in r.getMessage() for r in caplog.records)
    assert status(c, NEW) == 200


def test_the_log_never_holds_a_token(keys_file: Path, clock: Clock, caplog: pytest.LogCaptureFixture) -> None:
    auth = ServiceAuth("bdl", DECLARED, keys_file, clock=clock)
    with caplog.at_level(logging.DEBUG, logger="warden.keys"):
        publish(keys_file, entries(("new", NEW)))
        clock.tick()
        auth.authenticate(NEW)
        publish(keys_file, "{broken")
        clock.tick()
        auth.authenticate(NEW)
    assert NEW not in caplog.text
    assert OLD not in caplog.text


def test_a_valid_empty_map_does_replace_the_old_one(keys_file: Path, clock: Clock) -> None:
    # Revoking the last key produces `[]`; the service must then refuse everyone, as at startup.
    auth = ServiceAuth("bdl", DECLARED, keys_file, clock=clock)
    c = make_client(auth)
    publish(keys_file, [])
    clock.tick()
    assert statuses(c, OLD, KEEP) == (401, 401)


# ---- a Kubernetes projected secret ------------------------------------------------------------------------------


def test_a_symlink_swap_is_picked_up_even_when_size_and_mtime_are_identical(tmp_path: Path, clock: Clock) -> None:
    """The kubelet publishes `..data -> ..<timestamp>/` and the mounted file is a symlink through it; an update points
    `..data` at a new directory in one rename. Same-sized content and a forced equal mtime rule out the cheap checks."""
    first, second = tmp_path / "v1", tmp_path / "v2"
    for d in (first, second):
        d.mkdir()
    (first / "keys.json").write_text(json.dumps(entries(("old", OLD))))
    (second / "keys.json").write_text(json.dumps(entries(("neo", NEW))))  # same length: names and hashes are 3 / 64
    stamp = (first / "keys.json").stat().st_mtime_ns
    os.utime(second / "keys.json", ns=(stamp, stamp))
    assert (first / "keys.json").stat().st_size == (second / "keys.json").stat().st_size

    data = tmp_path / "..data"
    data.symlink_to(first)
    mounted = tmp_path / "keys.json"
    mounted.symlink_to(Path("..data") / "keys.json")

    auth = ServiceAuth("bdl", DECLARED, mounted, clock=clock)
    c = make_client(auth)
    assert statuses(c, OLD, NEW) == (200, 401)

    swap = tmp_path / "..data_tmp"
    swap.symlink_to(second)
    os.replace(swap, data)  # atomic: the link now points at the new directory
    clock.tick()
    assert statuses(c, NEW, OLD) == (200, 401)


def test_a_swap_to_an_invalid_directory_keeps_the_old_map(tmp_path: Path, clock: Clock) -> None:
    first, second = tmp_path / "v1", tmp_path / "v2"
    for d in (first, second):
        d.mkdir()
    (first / "keys.json").write_text(json.dumps(entries(("old", OLD))))
    (second / "keys.json").write_text("{half a write")
    data = tmp_path / "..data"
    data.symlink_to(first)
    mounted = tmp_path / "keys.json"
    mounted.symlink_to(Path("..data") / "keys.json")
    auth = ServiceAuth("bdl", DECLARED, mounted, clock=clock)
    c = make_client(auth)
    swap = tmp_path / "..data_tmp"
    swap.symlink_to(second)
    os.replace(swap, data)
    clock.tick()
    assert status(c, OLD) == 200


# ---- threads ----------------------------------------------------------------------------------------------------


def test_the_swap_is_safe_under_concurrent_requests(keys_file: Path) -> None:
    """KEEP is in every version of the file: if any reader ever saw a half-built or empty map it would get None."""
    auth = ServiceAuth("bdl", DECLARED, keys_file, reload_interval=0.001)
    stop = threading.Event()
    misses: list[str] = []
    errors: list[BaseException] = []

    def reader() -> None:
        try:
            while not stop.is_set():
                if auth.authenticate(KEEP) is None:
                    misses.append("keep")
                time.sleep(0.0002)  # yield the GIL: a spinning reader would starve the writer for seconds
        except BaseException as e:
            errors.append(e)

    threads = [threading.Thread(target=reader) for _ in range(4)]
    for t in threads:
        t.start()
    for n in range(40):
        pair = ("old", OLD) if n % 2 else ("new", NEW)
        publish(keys_file, entries(pair, ("keep", KEEP)) if n % 7 else "{torn")
        auth.reload_now()
    stop.set()
    for t in threads:
        t.join(5)
    assert errors == []
    assert misses == []


# ---- listeners and metrics --------------------------------------------------------------------------------------


def counts(registry: CollectorRegistry) -> dict[str, float]:
    return {
        s.labels["result"]: s.value
        for fam in registry.collect()
        if fam.name == "svc_key_reloads"
        for s in fam.samples
        if s.name.endswith("_total")
    }


def test_reloads_and_failures_are_counted_when_metrics_watch_the_keys(keys_file: Path, clock: Clock) -> None:
    registry = CollectorRegistry(auto_describe=True)
    metrics = install(FastAPI(), service="svc", registry=registry)
    auth = ServiceAuth("bdl", DECLARED, keys_file, clock=clock)
    assert counts(registry) == {}  # not exported until a service asks for it
    metrics.watch_keys(auth)
    assert counts(registry) == {"reloaded": 0, "failed": 0, "unreadable": 0}
    publish(keys_file, entries(("new", NEW)))
    clock.tick()
    auth.authenticate(NEW)
    publish(keys_file, "{broken")
    clock.tick()
    auth.authenticate(NEW)
    clock.tick()
    auth.authenticate(NEW)  # the same bad content again: not counted twice
    assert counts(registry) == {"reloaded": 1, "failed": 1, "unreadable": 0}


def test_watching_twice_does_not_double_count(keys_file: Path, clock: Clock) -> None:
    registry = CollectorRegistry(auto_describe=True)
    metrics = install(FastAPI(), service="svc", registry=registry)
    auth = ServiceAuth("bdl", DECLARED, keys_file, clock=clock)
    metrics.watch_keys(auth)
    metrics.watch_keys(auth)
    publish(keys_file, entries(("new", NEW)))
    clock.tick()
    auth.authenticate(NEW)
    assert counts(registry)["reloaded"] == 1


def test_a_reinstall_on_the_same_registry_replaces_the_reload_series(keys_file: Path) -> None:
    registry = CollectorRegistry(auto_describe=True)
    auth = ServiceAuth("bdl", DECLARED, keys_file)
    install(FastAPI(), service="svc", registry=registry).watch_keys(auth)
    install(FastAPI(), service="svc", registry=registry).watch_keys(auth)  # a rebuilt app: no duplicate-name error
    assert counts(registry) == {"reloaded": 0, "failed": 0, "unreadable": 0}
