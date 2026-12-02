"""`ServiceAuth.require_user(verifier, *, max_age_s=, unavailable_status=, header=)`: new in 0.5.0, real requests."""

import json
import logging
import time
from pathlib import Path
from typing import Annotated, Any

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry

from warden.fastapi import (
    USER_GUARD_ATTR,
    USER_ROUTE_ATTR,
    ServiceAuth,
    UserRoute,
    check_user_header,
    install,
    retry_after_seconds,
)
from warden.keys import USER_TOKEN_HEADER, Principal, digest
from warden.testing import LocalIssuer, assert_routes_guarded, assert_user_routes_guarded
from warden.user import User, UserTokenVerifier

ISS = "https://idp.test/"
AUD = "client-1"
ACTING = "bdl_" + "A" * 43
PLAIN = "bdl_" + "B" * 43
CUSTOM = "X-Person-Token"


def idp_is_down(url: str) -> bytes:
    raise OSError("the identity provider is unreachable")


class Stack:
    def __init__(self, tmp_path: Path, issuer: LocalIssuer, registry: CollectorRegistry | None = None) -> None:
        keys = tmp_path / "keys.json"
        keys.write_text(
            json.dumps(
                [
                    {"name": "svc", "sha256": digest(ACTING), "grants": "*", "acts_for_users": True},
                    {"name": "plain", "sha256": digest(PLAIN), "grants": "*"},
                ]
            )
        )
        self.issuer = issuer
        self.auth = ServiceAuth("bdl", {"items:read"}, keys)
        up = issuer.verifier(ISS, AUD)
        down = UserTokenVerifier(ISS, AUD, "https://idp.invalid/jwks", fetch=idp_is_down)
        self.app = FastAPI()
        self.metrics = install(self.app, "svc", registry=registry) if registry else install(self.app, "svc")
        auth = self.auth

        def read(who: Principal, user: User) -> dict[str, str]:
            return {"caller": who.name, "sub": user.sub}

        @self.app.get("/v1/me")
        def me(
            who: Annotated[Principal, Depends(auth.require("items:read"))],
            user: Annotated[User, Depends(auth.require_user(up))],
        ) -> dict[str, str]:
            return read(who, user)

        @self.app.get("/v1/fresh")
        def fresh(
            who: Annotated[Principal, Depends(auth.require("items:read"))],
            user: Annotated[User, Depends(auth.require_user(up, max_age_s=60))],
        ) -> dict[str, str]:
            return read(who, user)

        @self.app.get("/v1/ui")
        def ui(
            who: Annotated[Principal, Depends(auth.require("items:read"))],
            user: Annotated[User, Depends(auth.require_user(up, unavailable_status=503))],
        ) -> dict[str, str]:
            return read(who, user)

        @self.app.get("/v1/down-503")
        def down_503(
            who: Annotated[Principal, Depends(auth.require("items:read"))],
            user: Annotated[User, Depends(auth.require_user(down, unavailable_status=503))],
        ) -> dict[str, str]:
            return read(who, user)

        @self.app.get("/v1/down-default")
        def down_default(
            who: Annotated[Principal, Depends(auth.require("items:read"))],
            user: Annotated[User, Depends(auth.require_user(down))],
        ) -> dict[str, str]:
            return read(who, user)

        @self.app.get("/v1/custom")
        def custom(
            who: Annotated[Principal, Depends(auth.require("items:read"))],
            user: Annotated[User, Depends(auth.require_user(up, header=CUSTOM))],
        ) -> dict[str, str]:
            return read(who, user)

        self.client = TestClient(self.app)

    def token(self, **kw: Any) -> str:
        return self.issuer.token(iss=ISS, aud=AUD, **kw)

    def get(self, path: str, key: str | None, token: str | None = None, header: str = USER_TOKEN_HEADER) -> Any:
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        if token is not None:
            headers[header] = token
        return self.client.get(path, headers=headers)


@pytest.fixture
def stack(tmp_path: Path, issuer: LocalIssuer) -> Stack:
    return Stack(tmp_path, issuer)


def _build(stack: Stack, **kw: Any) -> Any:
    return stack.auth.require_user(stack.issuer.verifier(ISS, AUD), **kw)


def access_lines(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.name == "svc.access"]


# ---- max_age_s per route ----------------------------------------------------------------------------------------


def test_one_route_can_demand_a_fresh_token_while_another_does_not(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    stale = stack.token(iat=int(time.time()) - 120)  # exp is still minutes away
    with caplog.at_level(logging.INFO):
        lenient = stack.get("/v1/me", ACTING, stale)
        strict = stack.get("/v1/fresh", ACTING, stale)
    assert lenient.status_code == 200
    assert (strict.status_code, strict.json()) == (401, {"detail": "unauthorized"})
    assert access_lines(caplog)[1].outcome == "user_token_too_old"  # type: ignore[attr-defined]


def test_a_fresh_token_passes_the_strict_route(stack: Stack) -> None:
    r = stack.get("/v1/fresh", ACTING, stack.token())
    assert (r.status_code, r.json()) == (200, {"caller": "svc", "sub": "user-1"})


def test_a_token_with_no_iat_is_refused_on_the_strict_route_only(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    token = stack.token(without_iat=True)
    with caplog.at_level(logging.INFO):
        lenient = stack.get("/v1/me", ACTING, token)
        strict = stack.get("/v1/fresh", ACTING, token)
    assert (lenient.status_code, strict.status_code) == (200, 401)
    assert access_lines(caplog)[1].outcome == "user_iat_missing"  # type: ignore[attr-defined]


def test_the_age_refusals_are_counted_as_user_token_failures(tmp_path: Path, issuer: LocalIssuer) -> None:
    registry = CollectorRegistry(auto_describe=True)
    s = Stack(tmp_path, issuer, registry)
    s.get("/v1/fresh", ACTING, s.token(iat=int(time.time()) - 120))
    assert registry.get_sample_value("svc_auth_failures_total", {"reason": "user_token"}) == 1.0


@pytest.mark.parametrize("bad", [0, -1, float("nan"), float("inf"), True, "60"])
def test_a_bad_max_age_s_is_refused_when_the_dependency_is_built(stack: Stack, bad: Any) -> None:
    with pytest.raises(ValueError, match="max_age_s"):
        _build(stack, max_age_s=bad)


# ---- unavailable_status -----------------------------------------------------------------------------------------


def test_an_unreachable_provider_is_503_with_retry_after_when_the_route_asks(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO):
        r = stack.get("/v1/down-503", ACTING, stack.token())
    assert (r.status_code, r.json()) == (503, {"detail": "unavailable"})
    assert r.headers["Retry-After"] == "30"  # the verifier's default refetch_interval
    [line] = access_lines(caplog)
    assert (line.outcome, line.status) == ("user_jwks_unavailable", 503)  # type: ignore[attr-defined]


def test_the_default_is_still_401_for_an_unreachable_provider(stack: Stack, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO):
        r = stack.get("/v1/down-default", ACTING, stack.token())
    assert (r.status_code, r.json()) == (401, {"detail": "unauthorized"})
    assert "retry-after" not in r.headers
    [line] = access_lines(caplog)
    assert (line.outcome, line.status) == ("user_jwks_unavailable", 401)  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("interval", "expected"), [(30.0, 30), (7.2, 8), (7.0, 7), (0.2, 1), (0.001, 1), (45, 45), (299.9, 300)]
)
def test_retry_after_is_the_refetch_interval_rounded_up_and_at_least_one(interval: float, expected: int) -> None:
    assert retry_after_seconds(interval) == expected


@pytest.mark.parametrize(("interval", "expected"), [(7.2, "8"), (0.2, "1"), (45.0, "45")])
def test_the_503_waits_as_long_as_the_verifier_does_before_asking_the_provider_again(
    tmp_path: Path, issuer: LocalIssuer, interval: float, expected: str
) -> None:
    s = Stack(tmp_path, issuer)
    verifier = UserTokenVerifier(ISS, AUD, "https://idp.invalid/jwks", fetch=idp_is_down, refetch_interval=interval)
    auth = s.auth

    @s.app.get("/v1/slow")
    def slow(
        who: Annotated[Principal, Depends(auth.require("items:read"))],
        user: Annotated[User, Depends(auth.require_user(verifier, unavailable_status=503))],
    ) -> dict[str, str]:
        return {}

    r = s.get("/v1/slow", ACTING, s.token())
    assert (r.status_code, r.headers["Retry-After"]) == (503, expected)


def test_the_503_is_counted_with_the_same_reason_as_the_401(tmp_path: Path, issuer: LocalIssuer) -> None:
    registry = CollectorRegistry(auto_describe=True)
    s = Stack(tmp_path, issuer, registry)
    s.get("/v1/down-503", ACTING, s.token())
    s.get("/v1/down-default", ACTING, s.token())
    reason = registry.get_sample_value("svc_auth_failures_total", {"reason": "user_token"})
    codes = {
        code: registry.get_sample_value("svc_http_requests_total", {"method": "GET", "route": route, "code": code})
        for route, code in (("/v1/down-503", "503"), ("/v1/down-default", "401"))
    }
    assert reason == 2.0
    assert codes == {"503": 1.0, "401": 1.0}


@pytest.mark.parametrize(
    ("make", "status"),
    [
        (lambda s: (ACTING, None), 401),  # no user token
        (lambda s: (ACTING, "not-a-jwt"), 401),
        (lambda s: (ACTING, s.token(lifetime=-3600)), 401),
        (lambda s: (ACTING, s.issuer.token(iss=ISS, aud="elsewhere")), 401),
        (lambda s: (ACTING, s.issuer.forged_hs256(iss=ISS, aud=AUD)), 401),
        (
            lambda s: (ACTING, s.token(kid="not-in-the-jwks")),
            401,
        ),  # an unknown kid is the caller's problem, not an outage
        (lambda s: (PLAIN, s.token()), 403),
        (lambda s: (None, s.token()), 401),
        (lambda s: ("bdl_" + "Z" * 43, s.token()), 401),
    ],
)
def test_on_a_503_route_every_other_refusal_keeps_its_status(stack: Stack, make: Any, status: int) -> None:
    key, token = make(stack)
    assert stack.get("/v1/ui", key, token).status_code == status


def test_an_unknown_kid_on_a_503_route_is_kid_unknown_not_an_outage(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO):
        stack.get("/v1/ui", ACTING, stack.token(kid="not-in-the-jwks"))
    assert access_lines(caplog)[0].outcome == "user_kid_unknown"  # type: ignore[attr-defined]


@pytest.mark.parametrize("bad", [200, 500, 403, 0, True, False, "503", 401.5, None, 503.0])
def test_unavailable_status_accepts_401_or_503_only(stack: Stack, bad: Any) -> None:
    with pytest.raises(ValueError, match="unavailable_status"):
        _build(stack, unavailable_status=bad)


@pytest.mark.parametrize("good", [401, 503])
def test_unavailable_status_accepts_both_documented_values(stack: Stack, good: int) -> None:
    assert callable(_build(stack, unavailable_status=good))


# ---- header ----------------------------------------------------------------------------------------------------


def test_a_custom_header_carries_the_token(stack: Stack, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO):
        r = stack.get("/v1/custom", ACTING, stack.token(sub="u-5"), header=CUSTOM)
    assert (r.status_code, r.json()) == (200, {"caller": "svc", "sub": "u-5"})
    assert access_lines(caplog)[0].user == "u-5"  # type: ignore[attr-defined]


def test_the_header_name_is_case_insensitive(stack: Stack) -> None:
    assert stack.get("/v1/custom", ACTING, stack.token(), header=CUSTOM.lower()).status_code == 200
    assert stack.get("/v1/custom", ACTING, stack.token(), header=CUSTOM.upper()).status_code == 200


def test_the_default_header_is_not_read_on_a_route_with_a_custom_one(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO):
        r = stack.get("/v1/custom", ACTING, stack.token(), header=USER_TOKEN_HEADER)
    assert (r.status_code, r.json()) == (401, {"detail": "unauthorized"})
    assert access_lines(caplog)[0].outcome == "user_token_missing"  # type: ignore[attr-defined]


def test_the_custom_header_is_not_read_on_a_route_with_the_default_one(stack: Stack) -> None:
    assert stack.get("/v1/me", ACTING, stack.token(), header=CUSTOM).status_code == 401


def test_a_repeated_custom_header_is_ambiguous_like_the_default_one(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    headers = [("Authorization", f"Bearer {ACTING}"), (CUSTOM, stack.token()), (CUSTOM, stack.token())]
    with caplog.at_level(logging.INFO):
        r = stack.client.get("/v1/custom", headers=headers)
    assert r.status_code == 401
    assert access_lines(caplog)[0].outcome == "user_token_malformed"  # type: ignore[attr-defined]


def test_the_same_token_split_across_both_names_is_not_a_repeat(stack: Stack) -> None:
    """Only the configured name counts: a token in the default header next to a good one in the custom header is
    ignored, not an ambiguity."""
    headers = [
        ("Authorization", f"Bearer {ACTING}"),
        (USER_TOKEN_HEADER, "ignored"),
        (CUSTOM, stack.token()),
    ]
    assert stack.client.get("/v1/custom", headers=headers).status_code == 200


def test_the_openapi_schema_names_the_configured_header(stack: Stack) -> None:
    paths = stack.app.openapi()["paths"]
    custom = {p["name"] for p in paths["/v1/custom"]["get"]["parameters"]}
    default = {p["name"] for p in paths["/v1/me"]["get"]["parameters"]}
    assert CUSTOM in custom
    assert USER_TOKEN_HEADER not in custom
    assert USER_TOKEN_HEADER in default


BEFORE_THE_ALLOW_PATTERN = [  # every name the 0.5.0 draft refused explicitly: still refused, now by the pattern
    "Authorization",
    "authorization",
    "AUTHORIZATION",
    "Proxy-Authorization",
    "Cookie",
    "cookie",
    "Set-Cookie",
    "Host",
    "Content-Type",
    "content-length",
    "Content-Encoding",
    "Forwarded",
    "Connection",
    "Keep-Alive",
    "Proxy-Connection",
    "Proxy-Authenticate",
    "TE",
    "Trailer",
    "Transfer-Encoding",
    "Upgrade",
    "traceparent",
    "TraceState",
]
REQUEST_METADATA_AND_ODD_NAMES = [  # accepted by the refuse-list draft: proxies log them, or nginx drops them
    "Referer",
    "User-Agent",
    "Origin",
    "Via",
    "Max-Forwards",
    "Expect",
    "Range",
    "Cache-Control",
    "Sec-WebSocket-Key",
    "X_User_Token",
    "x.user.token",
]
PATTERN_BUT_FORBIDDEN = [  # fit `X-...` and still refused
    "X-Forwarded",
    "x-forwarded",
    "X-Forwarded-For",
    "x-forwarded-host",
    "X-Forwarded-Proto",
    "X-Forwarded-User",
    "X-Real-IP",
    "x-real-ip",
    "X-Request-Id",
    "X-Correlation-Id",
    "x-correlation-id",
    "X-Amzn-Trace-Id",
    "X-B3-TraceId",
    "X-B3-Sampled",
    "x-b3-spanid",
    "X-Cloud-Trace-Context",
    "X-Original-URL",
    "X-Original-Forwarded-For",
    "x-original-host",
    "X-HTTP-Method-Override",
    "X-Authorization",
    "X-Api-Key",
    "X-Auth-Token",
    "x-auth-token",
]
BAD_SHAPES = [
    "",
    " ",
    "X",
    "X-",
    "X--a",
    "X-a-",
    "-X-a",
    "XX-a",
    "X-a b",
    "X-a_b",
    "X-a.b",
    "X:Y",
    "X-Üser",
    "X-\u00b2",
    "x\ny",
    "X-a\r\nb",
    "X-a\x00b",
    "X-" + "a" * 63,  # 65 characters
    None,
    5,
    b"X-User",
]


@pytest.mark.parametrize("name", BEFORE_THE_ALLOW_PATTERN + REQUEST_METADATA_AND_ODD_NAMES + BAD_SHAPES)
def test_a_name_outside_the_x_pattern_is_refused(stack: Stack, name: Any) -> None:
    with pytest.raises(ValueError, match="header must be `X-` followed by"):
        _build(stack, header=name)


@pytest.mark.parametrize("name", PATTERN_BUT_FORBIDDEN)
def test_a_name_that_fits_the_pattern_but_has_a_meaning_of_its_own_is_refused(stack: Stack, name: str) -> None:
    with pytest.raises(ValueError, match="cannot carry the user token"):
        _build(stack, header=name)


@pytest.mark.parametrize(
    "name",
    [
        "X-Person-Token",
        "x-user-token",
        "X-User-Token",
        "X-A",
        "X-1",
        "X-" + "a" * 62,  # 64 characters
        "X-Forward",
        "X-Forwarder",
        "X-B3",
        "X-Originals",
        "X-Real-Ip-Not",
    ],
)
def test_valid_header_names_are_accepted_as_given(stack: Stack, name: str) -> None:
    assert check_user_header(name) == name
    assert callable(_build(stack, header=name))


def test_the_helper_refuses_the_same_names(stack: Stack) -> None:
    with pytest.raises(ValueError, match="header must be"):
        assert_user_routes_guarded(stack.app, issuer=stack.issuer, acting_key=ACTING, plain_key=PLAIN, header="Referer")


def test_the_default_header_constant_is_unchanged() -> None:
    assert USER_TOKEN_HEADER == "X-User-Token"


# ---- the test helper --------------------------------------------------------------------------------------------


def test_the_helper_finds_each_routes_own_header_and_age_limit(stack: Stack) -> None:
    """Routes with the default header, a custom one and an age limit, all on one app, all checked."""
    public = ["/v1/down-503", "/v1/down-default"]  # their verifier cannot reach an identity provider
    assert_user_routes_guarded(stack.app, issuer=stack.issuer, acting_key=ACTING, plain_key=PLAIN, public=public)


def test_the_helper_can_force_one_header_for_every_route(stack: Stack) -> None:
    app = FastAPI()
    auth = stack.auth
    verifier = stack.issuer.verifier(ISS, AUD)

    @app.get("/v1/only")
    def only(
        who: Annotated[Principal, Depends(auth.require("items:read"))],
        user: Annotated[User, Depends(auth.require_user(verifier, header=CUSTOM))],
    ) -> dict[str, str]:
        return {}

    assert_user_routes_guarded(app, issuer=stack.issuer, acting_key=ACTING, plain_key=PLAIN, header=CUSTOM)
    with pytest.raises(AssertionError, match="a good token from the test issuer was refused"):
        assert_user_routes_guarded(app, issuer=stack.issuer, acting_key=ACTING, plain_key=PLAIN, header="X-Other-Token")


def test_the_helper_refuses_a_header_that_cannot_carry_the_token(stack: Stack) -> None:
    with pytest.raises(ValueError, match="cannot carry the user token"):
        assert_user_routes_guarded(
            stack.app, issuer=stack.issuer, acting_key=ACTING, plain_key=PLAIN, header="X-Api-Key"
        )


def test_the_helper_catches_a_guard_that_ignores_the_age_limit_it_was_built_with(stack: Stack) -> None:
    app = FastAPI()
    verifier = stack.issuer.verifier(ISS, AUD)

    def lax() -> None:
        return None

    setattr(lax, USER_GUARD_ATTR, verifier)
    setattr(lax, USER_ROUTE_ATTR, UserRoute(CUSTOM, 60.0, 401))

    @app.get("/v1/lax")
    def lax_route(_: Annotated[None, Depends(lax)]) -> dict[str, str]:
        return {}

    with pytest.raises(AssertionError) as e:
        assert_user_routes_guarded(app, issuer=stack.issuer, acting_key=ACTING, plain_key=PLAIN)
    message = str(e.value)
    assert "a token older than max_age_s" in message
    assert "a token with no iat" in message


def test_enforce_and_the_route_check_pass_with_every_option_in_use(stack: Stack) -> None:
    stack.auth.enforce(stack.app)
    assert_routes_guarded(stack.app)


def test_a_route_with_two_different_user_dependencies_fails_loudly_naming_the_route(stack: Stack) -> None:
    app = FastAPI()
    auth = stack.auth
    verifier = stack.issuer.verifier(ISS, AUD)

    @app.get("/v1/two")
    def two(
        who: Annotated[Principal, Depends(auth.require("items:read"))],
        first: Annotated[User, Depends(auth.require_user(verifier))],
        second: Annotated[User, Depends(auth.require_user(verifier, header=CUSTOM, max_age_s=60))],
    ) -> dict[str, str]:
        return {}

    with pytest.raises(AssertionError, match=r"GET /v1/two declares require_user 2 times"):
        assert_user_routes_guarded(app, issuer=stack.issuer, acting_key=ACTING, plain_key=PLAIN)


def test_one_user_dependency_reached_twice_is_still_one(stack: Stack) -> None:
    app = FastAPI()
    auth = stack.auth
    user_dependency = auth.require_user(stack.issuer.verifier(ISS, AUD))

    def wrapper(user: Annotated[User, Depends(user_dependency)]) -> User:
        return user

    @app.get("/v1/once", dependencies=[Depends(user_dependency)])
    def once(
        who: Annotated[Principal, Depends(auth.require("items:read"))],
        direct: Annotated[User, Depends(user_dependency)],
        indirect: Annotated[User, Depends(wrapper)],
    ) -> dict[str, str]:
        return {}

    assert_user_routes_guarded(app, issuer=stack.issuer, acting_key=ACTING, plain_key=PLAIN)
