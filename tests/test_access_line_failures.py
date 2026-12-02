"""The access line never turns a request into a 500 (the 0.5.0 fix: 0.4.0 read `request.state.user.sub` unguarded)."""

import io
import json
import logging
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Annotated, Any

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient

from warden.fastapi import ServiceAuth, install
from warden.keys import USER_TOKEN_HEADER, Principal, digest
from warden.testing import LocalIssuer
from warden.user import User

ISS = "https://idp.test/"
AUD = "client-1"
ACTING = "bdl_" + "A" * 43
SUBJECT = "alice-the-subject"


class RaisingSub:
    """An object a service might keep on request.state.user whose `sub` is a property that blows up."""

    @property
    def sub(self) -> str:
        raise RuntimeError("no subject for you")


class NoSub:
    pass


class NumericSub:
    sub = 42


class LongSub:
    sub = "s" * 200_000


MARK = "\u2026"


# What a service might put on request.state.user, and the `user` field the line should then carry (None: no field).
OVERRIDES: dict[str, tuple[Any, str | None]] = {
    "str": (SUBJECT, SUBJECT),
    "empty-str": ("", None),
    "no-sub": (NoSub(), None),
    "sub-raises": (RaisingSub(), None),
    "sub-not-a-str": (NumericSub(), None),
    "int": (7, None),
    "user": (User("u-real", "u-real", ()), "u-real"),
    "long": ("a" * 200_000, "a" * 255 + MARK),
    "long-sub-on-an-object": (LongSub(), "s" * 255 + MARK),
    "exactly-256": ("b" * 256, "b" * 256),
    "257": ("c" * 257, "c" * 255 + MARK),
    "controls-in-the-kept-part": ("x\n" * 300, "x\\n" * 127 + "x" + MARK),
    "controls-only-past-the-cut": ("d" * 300 + "\n", "d" * 255 + MARK),
}


class Stack:
    def __init__(self, tmp_path: Path, issuer: LocalIssuer) -> None:
        keys = tmp_path / "keys.json"
        keys.write_text(json.dumps([{"name": "svc", "sha256": digest(ACTING), "grants": "*", "acts_for_users": True}]))
        self.issuer = issuer
        self.auth = ServiceAuth("bdl", {"items:read"}, keys)
        verifier = issuer.verifier(ISS, AUD)
        self.app = FastAPI()
        install(self.app, "svc")
        auth = self.auth

        @self.app.get("/v1/override/{kind}")
        def override(
            kind: str,
            request: Request,
            who: Annotated[Principal, Depends(auth.require("items:read"))],
            user: Annotated[User, Depends(auth.require_user(verifier))],
        ) -> dict[str, str]:
            request.state.user = OVERRIDES[kind][0]  # a service overwriting what warden set, as 0.4.0 did not expect
            return {"caller": who.name}

        @self.app.get("/v1/bare/{kind}")
        def bare(kind: str, request: Request) -> dict[str, str]:
            request.state.user = OVERRIDES[kind][0]  # no warden dependency at all
            return {"ok": "yes"}

        self.client = TestClient(self.app, raise_server_exceptions=False)

    def person(self, kind: str) -> Any:
        token = self.issuer.token(iss=ISS, aud=AUD)
        headers = {"Authorization": f"Bearer {ACTING}", USER_TOKEN_HEADER: token}
        return self.client.get(f"/v1/override/{kind}", headers=headers)


@pytest.fixture
def stack(tmp_path: Path, issuer: LocalIssuer) -> Stack:
    return Stack(tmp_path, issuer)


def access_lines(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.name == "svc.access"]


def warnings(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.name == "warden.fastapi" and r.levelno == logging.WARNING]


@pytest.mark.parametrize("kind", sorted(OVERRIDES))
def test_a_person_token_request_is_served_whatever_the_service_put_on_state_user(
    stack: Stack, caplog: pytest.LogCaptureFixture, kind: str
) -> None:
    with caplog.at_level(logging.INFO):
        r = stack.person(kind)
    assert (r.status_code, r.json()) == (200, {"caller": "svc"})
    [line] = access_lines(caplog)
    assert getattr(line, "user", None) == OVERRIDES[kind][1]


@pytest.mark.parametrize("kind", sorted(OVERRIDES))
def test_a_route_without_any_warden_dependency_is_served_too(
    stack: Stack, caplog: pytest.LogCaptureFixture, kind: str
) -> None:
    with caplog.at_level(logging.INFO):
        r = stack.client.get(f"/v1/bare/{kind}")
    assert (r.status_code, r.json()) == (200, {"ok": "yes"})
    [line] = access_lines(caplog)
    assert getattr(line, "user", None) == OVERRIDES[kind][1]


def test_a_line_without_a_user_has_no_user_key_even_when_state_user_is_junk(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO):
        stack.client.get("/v1/bare/no-sub")
    [line] = access_lines(caplog)
    assert hasattr(line, "user") is False


def test_a_sub_that_raises_is_warned_about_once_without_any_user_data(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO):
        for _ in range(3):
            stack.person("sub-raises")
    [warning] = warnings(caplog)
    expected_message = "access line not written (user:RuntimeError); the request was served normally"
    message = warning.getMessage()
    assert message == expected_message
    assert "no subject for you" not in caplog.text


class Strict(logging.Handler):
    """A handler with no protection of its own: whatever `format` or `emit` raises reaches the caller of `info`."""

    def __init__(self, error: Exception | None) -> None:
        super().__init__()
        self.error = error

    def emit(self, record: logging.LogRecord) -> None:
        self.format(record)
        if self.error is not None:
            raise self.error


class ExplodingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        raise ValueError("this formatter cannot format")


class ExplodingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        raise KeyError("this filter cannot decide")


def attach(logger_name: str, handler: logging.Handler) -> Callable[[], None]:
    logger = logging.getLogger(logger_name)
    logger.addHandler(handler)
    return lambda: logger.removeHandler(handler)


@pytest.fixture
def broken_access_log() -> Iterator[Callable[[logging.Handler], Callable[[], None]]]:
    """Attach handlers to the access logger, and take them off again however the test ends. `add` returns the undo
    for one handler (removing it twice is harmless)."""
    undo: list[Callable[[], None]] = []

    def add(handler: logging.Handler) -> Callable[[], None]:
        undo.append(attach("svc.access", handler))
        return undo[-1]

    yield add
    for fn in undo:
        fn()


def test_a_formatter_error_that_a_handler_lets_escape_does_not_become_a_500(
    stack: Stack, caplog: pytest.LogCaptureFixture, broken_access_log: Callable[[logging.Handler], Callable[[], None]]
) -> None:
    handler = Strict(None)
    handler.setFormatter(ExplodingFormatter())
    broken_access_log(handler)
    with caplog.at_level(logging.INFO):
        first = stack.person("user")
        second = stack.person("user")
    expected = (200, 200)
    statuses = (first.status_code, second.status_code)
    assert statuses == expected
    [warning] = warnings(caplog)  # one kind, two requests, one warning
    expected_message = "access line not written (emit:ValueError); the request was served normally"
    message = warning.getMessage()
    assert message == expected_message
    assert "u-real" not in caplog.text


def test_a_formatter_error_inside_a_standard_handler_is_swallowed_by_logging_not_by_warden(
    stack: Stack,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    broken_access_log: Callable[[logging.Handler], Callable[[], None]],
) -> None:
    """`logging.Handler.handleError` swallows it and prints the traceback to stderr: warden never sees the error, so
    it logs nothing, and the request is fine."""
    handler = logging.StreamHandler(io.StringIO())
    handler.setFormatter(ExplodingFormatter())
    broken_access_log(handler)
    with caplog.at_level(logging.INFO):
        r = stack.person("user")
    assert r.status_code == 200
    assert warnings(caplog) == []
    assert "this formatter cannot format" in capsys.readouterr().err


def test_a_handler_that_raises_does_not_become_a_500(
    stack: Stack, caplog: pytest.LogCaptureFixture, broken_access_log: Callable[[logging.Handler], Callable[[], None]]
) -> None:
    broken_access_log(Strict(OSError("disk full")))
    with caplog.at_level(logging.INFO):
        r = stack.person("user")
    assert (r.status_code, r.json()) == (200, {"caller": "svc"})
    [warning] = warnings(caplog)
    assert "emit:OSError" in warning.getMessage()
    assert "disk full" not in caplog.text


def test_a_filter_that_raises_does_not_become_a_500(stack: Stack, caplog: pytest.LogCaptureFixture) -> None:
    access = logging.getLogger("svc.access")
    bad = ExplodingFilter()
    access.addFilter(bad)
    try:
        with caplog.at_level(logging.INFO):
            r = stack.person("user")
    finally:
        access.removeFilter(bad)
    assert r.status_code == 200
    assert "emit:KeyError" in warnings(caplog)[0].getMessage()


def test_each_distinct_failure_kind_warns_once(
    stack: Stack, caplog: pytest.LogCaptureFixture, broken_access_log: Callable[[logging.Handler], Callable[[], None]]
) -> None:
    formatter_fails = Strict(None)
    formatter_fails.setFormatter(ExplodingFormatter())
    remove_formatter_failure = broken_access_log(formatter_fails)
    with caplog.at_level(logging.INFO):
        stack.person("user")
        stack.person("user")
        remove_formatter_failure()
        broken_access_log(Strict(OSError("x")))
        stack.person("user")
        stack.person("user")
    kinds = sorted(w.getMessage().split("(")[1].split(")")[0] for w in warnings(caplog))
    assert kinds == ["emit:OSError", "emit:ValueError"]


def test_even_a_broken_root_handler_cannot_turn_the_warning_into_a_500(
    stack: Stack, broken_access_log: Callable[[logging.Handler], Callable[[], None]]
) -> None:
    """The warning goes to the root logger's handlers too: if one of them raises, the request is still served."""
    broken_access_log(Strict(OSError("x")))
    root_undo = attach("", Strict(RuntimeError("the root handler is broken as well")))
    try:
        r = stack.person("user")
    finally:
        root_undo()
    assert (r.status_code, r.json()) == (200, {"caller": "svc"})


def test_the_metrics_still_count_the_request_when_the_access_line_fails(
    tmp_path: Path, issuer: LocalIssuer, broken_access_log: Callable[[logging.Handler], Callable[[], None]]
) -> None:
    from prometheus_client import CollectorRegistry  # noqa: PLC0415

    registry = CollectorRegistry(auto_describe=True)
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps([{"name": "svc", "sha256": digest(ACTING), "grants": "*"}]))
    app = FastAPI()
    install(app, "svc", registry=registry)

    @app.get("/v1/x")
    def x() -> dict[str, str]:
        return {}

    broken_access_log(Strict(OSError("x")))
    assert TestClient(app).get("/v1/x").status_code == 200
    count = registry.get_sample_value("svc_http_requests_total", {"method": "GET", "route": "/v1/x", "code": "200"})
    assert count == 1.0
