"""ServiceAuth.require_user: the acts_for_users gate, the access line, the metrics and the test helper."""

import json
import logging
from pathlib import Path
from typing import Annotated, Any

import pytest
from fastapi import APIRouter, Depends, FastAPI
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry

from warden.fastapi import USER_GUARD_ATTR, ServiceAuth, install
from warden.keys import USER_TOKEN_HEADER, HashMap, Principal, digest
from warden.testing import LocalIssuer, assert_routes_guarded, assert_user_routes_guarded
from warden.user import User, UserTokenVerifier

ISS = "https://idp.test/"
AUD = "client-1"
ACTING = "bdl_" + "A" * 43
PLAIN = "bdl_" + "B" * 43
DECLARED = {"items:read", "items:reveal"}
EXPECTED_FIELDS = [
    "request_id",
    "trace_id",
    "parent_span_id",
    "consumer",
    "method",
    "route",
    "status",
    "outcome",
    "duration_ms",
]


def write_map(path: Path, *entries: dict[str, Any]) -> Path:
    path.write_text(json.dumps(list(entries)))
    return path


def key_map(tmp_path: Path) -> Path:
    return write_map(
        tmp_path / "keys.json",
        {"name": "svc", "sha256": digest(ACTING), "grants": "*", "acts_for_users": True},
        {"name": "plain", "sha256": digest(PLAIN), "grants": "*"},
    )


class Stack:
    def __init__(self, tmp_path: Path, issuer: LocalIssuer, registry: CollectorRegistry | None = None) -> None:
        self.issuer = issuer
        self.auth = ServiceAuth("bdl", DECLARED, key_map(tmp_path))
        self.verifier: UserTokenVerifier = issuer.verifier(ISS, AUD)
        self.app = FastAPI()
        self.metrics = install(self.app, service="svc", registry=registry) if registry else install(self.app, "svc")
        auth, verifier = self.auth, self.verifier

        @self.app.get("/v1/me")
        def me(
            who: Annotated[Principal, Depends(auth.require("items:read"))],
            user: Annotated[User, Depends(auth.require_user(verifier))],
        ) -> dict[str, Any]:
            return {"caller": who.name, "sub": user.sub, "username": user.username, "groups": list(user.groups)}

        @self.app.get("/v1/plain")
        def plain(who: Annotated[Principal, Depends(auth.require("items:read"))]) -> dict[str, str]:
            return {"caller": who.name}

        self.client = TestClient(self.app)

    def token(self, **kw: Any) -> str:
        return self.issuer.token(iss=ISS, aud=AUD, **kw)

    def get(self, path: str, key: str | None, token: str | None = None) -> Any:
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        if token is not None:
            headers[USER_TOKEN_HEADER] = token
        return self.client.get(path, headers=headers)


@pytest.fixture
def stack(tmp_path: Path, issuer: LocalIssuer) -> Stack:
    return Stack(tmp_path, issuer)


def access_lines(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.name == "svc.access"]


# ---- the gate ---------------------------------------------------------------------------------------------------


def test_an_acting_key_with_a_good_token_reaches_the_handler(stack: Stack) -> None:
    r = stack.get("/v1/me", ACTING, stack.token(sub="u-9", claims={"preferred_username": "ada", "groups": ["ops"]}))
    assert (r.status_code, r.json()) == (
        200,
        {"caller": "svc", "sub": "u-9", "username": "ada", "groups": ["ops"]},
    )


def test_a_key_without_the_flag_is_refused_403_not_served_as_itself(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO):
        r = stack.get("/v1/me", PLAIN, stack.token())
    assert (r.status_code, r.json()) == (403, {"detail": "forbidden"})
    [line] = access_lines(caplog)
    assert (line.consumer, line.outcome, line.status) == ("plain", "user_context_not_allowed", 403)  # type: ignore[attr-defined]


def test_a_key_without_the_flag_is_refused_even_with_no_token(stack: Stack) -> None:
    assert stack.get("/v1/me", PLAIN).status_code == 403


def test_the_flag_does_not_leak_to_routes_that_do_not_ask_for_a_user(stack: Stack) -> None:
    # A plain key still works on a route without the user dependency, and a user token sent there is simply not read.
    r = stack.get("/v1/plain", PLAIN, stack.token())
    assert (r.status_code, r.json()) == (200, {"caller": "plain"})


def test_an_acting_key_without_a_token_is_401(stack: Stack, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO):
        r = stack.get("/v1/me", ACTING)
    assert (r.status_code, r.json()) == (401, {"detail": "unauthorized"})
    assert access_lines(caplog)[0].outcome == "user_token_missing"  # type: ignore[attr-defined]


def test_two_user_token_headers_are_ambiguous(stack: Stack, caplog: pytest.LogCaptureFixture) -> None:
    headers = [
        ("Authorization", f"Bearer {ACTING}"),
        (USER_TOKEN_HEADER, stack.token()),
        (USER_TOKEN_HEADER, stack.token()),
    ]
    with caplog.at_level(logging.INFO):
        r = stack.client.get("/v1/me", headers=headers)
    assert r.status_code == 401
    assert access_lines(caplog)[0].outcome == "user_token_malformed"  # type: ignore[attr-defined]


def test_no_key_at_all_is_the_usual_401(stack: Stack) -> None:
    assert stack.get("/v1/me", None, stack.token()).status_code == 401
    assert stack.get("/v1/me", "bdl_" + "Z" * 43, stack.token()).status_code == 401


@pytest.mark.parametrize(
    ("make", "outcome"),
    [
        (lambda s: s.token(lifetime=-3600), "user_token_expired"),
        (lambda s: s.issuer.token(iss=ISS + "x", aud=AUD), "user_issuer_invalid"),
        (lambda s: s.issuer.token(iss=ISS, aud="elsewhere"), "user_audience_invalid"),
        (lambda s: s.issuer.forged_hs256(iss=ISS, aud=AUD), "user_alg_not_allowed"),
        (lambda s: s.issuer.forged_none(iss=ISS, aud=AUD), "user_alg_not_allowed"),
        (lambda s: s.token(claims={"groups": "ops"}), "user_claims_invalid"),
        (lambda s: "not-a-jwt", "user_token_malformed"),
    ],
)
def test_every_bad_token_is_the_same_401_on_the_wire_and_specific_in_the_log(
    stack: Stack, caplog: pytest.LogCaptureFixture, make: Any, outcome: str
) -> None:
    token = make(stack)
    with caplog.at_level(logging.INFO):
        r = stack.get("/v1/me", ACTING, token)
    assert (r.status_code, r.json()) == (401, {"detail": "unauthorized"})
    [line] = access_lines(caplog)
    assert line.outcome == outcome  # type: ignore[attr-defined]
    assert token not in repr(line.__dict__)
    assert token not in caplog.text


def test_the_forwarded_identity_is_the_verified_token_not_a_header(stack: Stack) -> None:
    r = stack.client.get(
        "/v1/me",
        headers={
            "Authorization": f"Bearer {ACTING}",
            USER_TOKEN_HEADER: stack.token(sub="real-user"),
            "X-User": "admin",
            "X-User-Id": "admin",
            "X-Forwarded-User": "admin",
            "X-Auth-Request-User": "admin",
        },
    )
    assert r.json()["sub"] == "real-user"


# ---- the access line --------------------------------------------------------------------------------------------


def test_the_access_line_gains_user_only_when_there_is_one(stack: Stack, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO):
        stack.get("/v1/me", ACTING, stack.token(sub="u-7"))
        stack.get("/v1/plain", ACTING)
    with_user, without = access_lines(caplog)
    assert with_user.user == "u-7"  # type: ignore[attr-defined]
    assert not hasattr(without, "user")


def extras(record: logging.LogRecord) -> list[str]:
    standard = set(logging.LogRecord("n", 0, "p", 0, "m", (), None).__dict__) | {"message", "asctime", "taskName"}
    return [k for k in record.__dict__ if k not in standard]


def test_log_format_is_unchanged_for_a_line_without_a_user(stack: Stack, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO):
        stack.get("/v1/plain", ACTING)
        stack.get("/v1/plain", None)
        stack.get("/v1/me", PLAIN, stack.token())  # refused before any user was verified
    plain_ok, refused, user_refused = access_lines(caplog)
    assert extras(plain_ok) == EXPECTED_FIELDS
    assert extras(refused) == EXPECTED_FIELDS
    assert extras(user_refused) == EXPECTED_FIELDS


def test_a_line_with_a_user_appends_user_after_the_existing_fields(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO):
        stack.get("/v1/me", ACTING, stack.token())
    assert extras(access_lines(caplog)[0]) == [*EXPECTED_FIELDS, "user"]


def test_a_verified_user_is_on_the_line_even_when_the_grant_check_then_refuses(
    tmp_path: Path, issuer: LocalIssuer, caplog: pytest.LogCaptureFixture
) -> None:
    entry = {"name": "svc", "sha256": digest(ACTING), "grants": "items:read", "acts_for_users": True}
    auth = ServiceAuth("bdl", DECLARED, write_map(tmp_path / "k.json", entry))
    verifier = issuer.verifier(ISS, AUD)
    app = FastAPI()
    install(app, "svc")

    @app.get("/v1/reveal")
    def reveal(
        user: Annotated[User, Depends(auth.require_user(verifier))],  # resolved first, so the user is known
        who: Annotated[Principal, Depends(auth.require("items:reveal"))],  # the key lacks this grant
    ) -> dict[str, str]:
        return {}

    headers = {"Authorization": f"Bearer {ACTING}", USER_TOKEN_HEADER: issuer.token(iss=ISS, aud=AUD, sub="u-3")}
    with caplog.at_level(logging.INFO):
        r = TestClient(app).get("/v1/reveal", headers=headers)
    assert r.status_code == 403
    [line] = access_lines(caplog)
    assert (line.user, line.outcome) == ("u-3", "forbidden")  # type: ignore[attr-defined]


# ---- metrics ----------------------------------------------------------------------------------------------------


def reasons(registry: CollectorRegistry) -> dict[str, float]:
    out = {}
    for fam in registry.collect():
        if fam.name == "svc_auth_failures":
            out = {s.labels["reason"]: s.value for s in fam.samples if s.name.endswith("_total")}
    return out


def test_user_refusals_are_counted_and_the_default_series_set_is_unchanged(tmp_path: Path, issuer: LocalIssuer) -> None:
    registry = CollectorRegistry(auto_describe=True)
    s = Stack(tmp_path, issuer, registry)
    assert reasons(registry) == {"missing": 0, "unknown": 0, "forbidden": 0}  # exactly the three series of 0.3
    s.get("/v1/me", PLAIN, s.token())
    s.get("/v1/me", ACTING)
    s.get("/v1/me", ACTING, "junk")
    assert reasons(registry) == {"missing": 0, "unknown": 0, "forbidden": 0, "user_context": 1, "user_token": 2}


def test_seed_user_reasons_creates_both_at_zero(tmp_path: Path, issuer: LocalIssuer) -> None:
    registry = CollectorRegistry(auto_describe=True)
    s = Stack(tmp_path, issuer, registry)
    assert s.metrics is not None
    s.metrics.seed_user_reasons()
    assert reasons(registry) == {"missing": 0, "unknown": 0, "forbidden": 0, "user_token": 0, "user_context": 0}


# ---- enforce and the test helpers -------------------------------------------------------------------------------


def test_a_route_with_only_the_user_dependency_is_not_guarded(stack: Stack) -> None:
    auth, verifier = stack.auth, stack.verifier

    @stack.app.get("/v1/user-only")
    def user_only(user: Annotated[User, Depends(auth.require_user(verifier))]) -> dict[str, str]:
        return {}

    with pytest.raises(RuntimeError, match="GET /v1/user-only"):
        stack.auth.enforce(stack.app)


def test_enforce_passes_with_both_dependencies(stack: Stack) -> None:
    stack.auth.enforce(stack.app)
    assert_routes_guarded(stack.app)


def test_the_helper_passes_on_a_correct_app(stack: Stack) -> None:
    assert_user_routes_guarded(stack.app, issuer=stack.issuer, acting_key=ACTING, plain_key=PLAIN)


def test_the_helper_fails_when_nothing_declares_the_user_dependency(stack: Stack) -> None:
    app = FastAPI()
    auth = stack.auth

    @app.get("/v1/plain")
    def plain(who: Annotated[Principal, Depends(auth.require("items:read"))]) -> dict[str, str]:
        return {}

    with pytest.raises(AssertionError, match="no routes under /v1 declare"):
        assert_user_routes_guarded(app, issuer=stack.issuer, acting_key=ACTING, plain_key=PLAIN)


def lax_guard(verifier: UserTokenVerifier) -> Any:
    """A broken user dependency that lets everything through: what the helper exists to catch."""

    def dependency() -> None:
        return None

    setattr(dependency, USER_GUARD_ATTR, verifier)
    return dependency


def test_the_helper_catches_a_guard_that_lets_everything_through(stack: Stack) -> None:
    app = FastAPI()
    lax = lax_guard(stack.verifier)

    @app.get("/v1/open")
    def open_route(_: Annotated[None, Depends(lax)]) -> dict[str, str]:
        return {}

    with pytest.raises(AssertionError) as e:
        assert_user_routes_guarded(app, issuer=stack.issuer, acting_key=ACTING, plain_key=PLAIN)
    message = str(e.value)
    for case in ("a key without acts_for_users", "no user token", "another issuer", "an HS256 forgery", "alg none"):
        assert case in message


def test_the_helper_notices_when_the_apps_verifier_does_not_trust_the_issuer(
    tmp_path: Path, issuer: LocalIssuer
) -> None:
    stranger = LocalIssuer(kid="stranger")  # the app trusts this key, the test signs with another
    s = Stack(tmp_path, stranger)
    with pytest.raises(AssertionError, match=r"build the app's verifier with issuer\.verifier"):
        assert_user_routes_guarded(s.app, issuer=issuer, acting_key=ACTING, plain_key=PLAIN)


def test_the_helper_handles_path_parameters_and_skips_public(stack: Stack) -> None:
    auth, verifier = stack.auth, stack.verifier

    @stack.app.get("/v1/items/{item_id}")
    def item(
        item_id: str,
        who: Annotated[Principal, Depends(auth.require("items:read"))],
        user: Annotated[User, Depends(auth.require_user(verifier))],
    ) -> dict[str, str]:
        return {"id": item_id}

    assert_user_routes_guarded(stack.app, issuer=stack.issuer, acting_key=ACTING, plain_key=PLAIN)


# ---- acts_for_users in the key map -----------------------------------------------------------------------------


def parse(entries: list[dict[str, Any]]) -> HashMap:
    return HashMap.from_json("bdl", json.dumps(entries), frozenset(DECLARED))


def test_an_old_map_without_the_field_means_false() -> None:
    hm = parse([{"name": "a", "sha256": digest(ACTING), "grants": "*"}])
    who = hm.principal(ACTING)
    assert who is not None
    assert who.acts_for_users is False


def test_a_map_with_the_flag_sets_it() -> None:
    hm = parse([{"name": "a", "sha256": digest(ACTING), "grants": "*", "acts_for_users": True}])
    who = hm.principal(ACTING)
    assert who is not None
    assert who.acts_for_users is True


def test_an_unknown_future_field_is_still_ignored() -> None:
    hm = parse([{"name": "a", "sha256": digest(ACTING), "grants": "*", "expires": "2030-01-01", "tier": 3}])
    assert hm.names == {"a"}


@pytest.mark.parametrize("bad", ["true", "false", 1, 0, [True], {"a": 1}])
def test_a_flag_that_is_not_a_boolean_is_refused_not_coerced(bad: object) -> None:
    entries = [{"name": "a", "sha256": digest(ACTING), "grants": "*", "acts_for_users": bad}]
    with pytest.raises(ValueError, match="acts_for_users"):
        parse(entries)


@pytest.mark.parametrize(
    "raw",
    [
        "{}",
        '"text"',
        "[1]",
        '[{"name": "a"}]',
        '[{"name": 1, "sha256": "x", "grants": "*"}]',
        "not json",
        "",
    ],
)
def test_every_malformed_map_is_a_value_error(raw: str) -> None:
    declared = frozenset(DECLARED)
    with pytest.raises(ValueError):  # noqa: PT011 - the contract is the exception type: a reload relies on it
        HashMap.from_json("bdl", raw, declared)


def test_the_helper_finds_user_routes_inside_an_included_router(stack: Stack) -> None:
    router = APIRouter(prefix="/inc")
    auth, verifier = stack.auth, stack.verifier

    @router.get("/me")
    def me(
        who: Annotated[Principal, Depends(auth.require("items:read"))],
        user: Annotated[User, Depends(auth.require_user(verifier))],
    ) -> dict[str, str]:
        return {}

    app = FastAPI()
    app.include_router(router, prefix="/v1")
    assert_user_routes_guarded(app, issuer=stack.issuer, acting_key=ACTING, plain_key=PLAIN)
