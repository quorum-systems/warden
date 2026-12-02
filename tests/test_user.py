"""warden.user: the token checks, the key and JWKS policy, and the fetch itself (a real loopback server, no network)."""

from __future__ import annotations

import http.server
import importlib
import json
import logging
import sys
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from jwt.algorithms import ECAlgorithm, OKPAlgorithm

from warden.testing import LocalIssuer, _segment
from warden.user import ALLOWED_ALGORITHMS, User, UserTokenError, UserTokenVerifier

ISS = "https://idp.test/application/o/app/"
AUD = "client-1"
URL = "https://idp.test/jwks"


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class Feed:
    """A JWKS endpoint that counts fetches and can be told to fail or to answer something else."""

    def __init__(self, body: bytes) -> None:
        self.body: bytes | Exception = body
        self.calls = 0

    def __call__(self, url: str) -> bytes:
        self.calls += 1
        if isinstance(self.body, Exception):
            raise self.body
        return self.body


def verifier_for(feed: Feed, clock: Clock | None = None, **kw: Any) -> UserTokenVerifier:
    return UserTokenVerifier(ISS, AUD, URL, fetch=feed, clock=clock or Clock(), **kw)


def outcome_of(v: UserTokenVerifier, token: str) -> str:
    with pytest.raises(UserTokenError) as e:
        v.verify(token)
    return e.value.outcome


def good(issuer: LocalIssuer, **kw: Any) -> str:
    return issuer.token(iss=kw.pop("iss", ISS), aud=kw.pop("aud", AUD), **kw)


@pytest.fixture
def feed(issuer: LocalIssuer) -> Feed:
    return Feed(issuer.jwks_bytes())


@pytest.fixture
def verifier(feed: Feed) -> UserTokenVerifier:
    return verifier_for(feed)


# ---- the happy path and the shape of User -----------------------------------------------------------------------


def test_a_good_token_gives_a_user(issuer: LocalIssuer, verifier: UserTokenVerifier) -> None:
    token = good(issuer, sub="u-1", claims={"preferred_username": "ada", "groups": ["ops", "dev"]})
    assert verifier.verify(token) == User("u-1", "ada", ("ops", "dev"))


def test_username_falls_back_to_sub_and_groups_default_to_empty(
    issuer: LocalIssuer, verifier: UserTokenVerifier
) -> None:
    expected = User("u-2", "u-2", ())
    plain = verifier.verify(good(issuer, sub="u-2"))
    empty_name = verifier.verify(good(issuer, sub="u-2", claims={"preferred_username": ""}))
    assert plain == expected
    assert empty_name.username == "u-2"


def test_a_custom_groups_claim(issuer: LocalIssuer, feed: Feed) -> None:
    v = verifier_for(feed, groups_claim="roles")
    token = good(issuer, claims={"roles": ["admin"], "groups": ["ignored"]})
    assert v.verify(token).groups == ("admin",)


@pytest.mark.parametrize("bad", ["ops,dev", [1], ["ok", 2], None, {"ops": True}, 7, [["nested"]]])
def test_groups_that_are_not_a_list_of_strings_are_an_error_not_a_coercion(
    issuer: LocalIssuer, verifier: UserTokenVerifier, bad: object
) -> None:
    assert outcome_of(verifier, good(issuer, claims={"groups": bad})) == "user_claims_invalid"


@pytest.mark.parametrize("name", [7, ["ada"], {"n": 1}])
def test_a_preferred_username_that_is_not_a_string_is_an_error(
    issuer: LocalIssuer, verifier: UserTokenVerifier, name: object
) -> None:
    assert outcome_of(verifier, good(issuer, claims={"preferred_username": name})) == "user_claims_invalid"


def test_user_is_frozen() -> None:
    u = User("a", "a", ())
    with pytest.raises(AttributeError):
        u.sub = "b"  # type: ignore[misc]


# ---- claims: iss, aud, exp, nbf, iat, sub ------------------------------------------------------------------------


@pytest.mark.parametrize("iss", [ISS.rstrip("/"), ISS + "x", "https://idp.test/application/o/other/", ISS.upper()])
def test_issuer_must_match_exactly(issuer: LocalIssuer, verifier: UserTokenVerifier, iss: str) -> None:
    assert outcome_of(verifier, good(issuer, iss=iss)) == "user_issuer_invalid"


@pytest.mark.parametrize("aud", [AUD + "x", "x" + AUD, AUD.upper(), "", [AUD + "x"], [], [AUD.upper(), "other"]])
def test_audience_must_match_exactly(issuer: LocalIssuer, verifier: UserTokenVerifier, aud: str | list[str]) -> None:
    assert outcome_of(verifier, good(issuer, aud=aud)) in {"user_audience_invalid", "user_claims_invalid"}


def test_audience_may_be_a_list_that_contains_ours(issuer: LocalIssuer, verifier: UserTokenVerifier) -> None:
    assert verifier.verify(good(issuer, aud=["other", AUD])).sub == "user-1"


def test_an_audience_of_the_wrong_type_is_refused(issuer: LocalIssuer, verifier: UserTokenVerifier) -> None:
    token = good(issuer, claims={"aud": 5})
    assert outcome_of(verifier, token) in {"user_audience_invalid", "user_claims_invalid"}


def test_exp_is_required_and_enforced(issuer: LocalIssuer, verifier: UserTokenVerifier) -> None:
    body = {"iss": ISS, "aud": AUD, "sub": "u"}
    no_exp = jwt.encode(body, issuer._private, algorithm="RS256", headers={"kid": issuer.kid})
    assert outcome_of(verifier, no_exp) == "user_claims_invalid"
    assert outcome_of(verifier, good(issuer, lifetime=-120)) == "user_token_expired"
    odd = jwt.encode(body | {"exp": "tomorrow"}, issuer._private, algorithm="RS256", headers={"kid": issuer.kid})
    assert outcome_of(verifier, odd) in {"user_claims_invalid", "user_token_malformed"}


def test_leeway_is_applied_to_exp_nbf_and_iat(issuer: LocalIssuer, feed: Feed) -> None:
    v = verifier_for(feed, leeway=30)
    now = int(time.time())
    assert v.verify(good(issuer, lifetime=-10)).sub == "user-1"  # expired 10 s ago, inside the 30 s leeway
    assert outcome_of(v, good(issuer, lifetime=-90)) == "user_token_expired"
    assert v.verify(good(issuer, claims={"nbf": now + 10})).sub == "user-1"
    assert outcome_of(v, good(issuer, claims={"nbf": now + 300})) == "user_token_not_yet_valid"
    assert v.verify(good(issuer, claims={"iat": now + 10})).sub == "user-1"
    assert outcome_of(v, good(issuer, claims={"iat": now + 300})) == "user_token_not_yet_valid"


def test_zero_leeway_is_strict(issuer: LocalIssuer, feed: Feed) -> None:
    v = verifier_for(feed, leeway=0)
    assert outcome_of(v, good(issuer, lifetime=-2)) == "user_token_expired"


@pytest.mark.parametrize("sub", [None, "", 5])
def test_sub_must_be_a_non_empty_string(issuer: LocalIssuer, verifier: UserTokenVerifier, sub: object) -> None:
    now = int(time.time())
    body: dict[str, Any] = {"iss": ISS, "aud": AUD, "iat": now, "exp": now + 60}
    if sub is not None:
        body["sub"] = sub
    token = jwt.encode(body, issuer._private, algorithm="RS256", headers={"kid": issuer.kid})
    assert outcome_of(verifier, token) in {"user_claims_invalid"}


def test_a_tampered_payload_fails_the_signature(issuer: LocalIssuer, verifier: UserTokenVerifier) -> None:
    head, _, rest = good(issuer, sub="u-1").partition(".")
    _, _, sig = rest.partition(".")
    forged = good(issuer, sub="admin").split(".")[1]
    assert outcome_of(verifier, f"{head}.{forged}.{sig}") == "user_signature_invalid"


def test_a_token_signed_by_another_key_with_our_kid_fails(issuer: LocalIssuer, verifier: UserTokenVerifier) -> None:
    other = LocalIssuer(kid=issuer.kid)
    assert outcome_of(verifier, good(other)) == "user_signature_invalid"


# ---- algorithms: refused before any key is fetched or signature checked ------------------------------------------


@pytest.mark.parametrize("alg", ["none", "HS256", "HS384", "HS512", "hs256", "RS1", "", "ES256K", "EdDSA2"])
def test_these_algorithms_cannot_be_configured(feed: Feed, alg: str) -> None:
    with pytest.raises(ValueError, match="not allowed"):
        verifier_for(feed, algorithms=(alg,))


def test_an_empty_allow_list_is_refused(feed: Feed) -> None:
    with pytest.raises(ValueError, match="empty"):
        verifier_for(feed, algorithms=())


def test_the_allowed_set_is_exactly_the_asymmetric_family() -> None:
    assert {
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"
    } == ALLOWED_ALGORITHMS  # fmt: skip


def test_hs256_forgery_and_alg_none_are_refused_without_touching_the_issuer(
    issuer: LocalIssuer, feed: Feed, verifier: UserTokenVerifier
) -> None:
    assert outcome_of(verifier, issuer.forged_hs256(iss=ISS, aud=AUD)) == "user_alg_not_allowed"
    assert outcome_of(verifier, issuer.forged_none(iss=ISS, aud=AUD)) == "user_alg_not_allowed"
    assert feed.calls == 0  # the header check came first: no key was fetched, no signature looked at


def test_an_algorithm_outside_the_configured_list_is_refused_even_if_valid(issuer: LocalIssuer, feed: Feed) -> None:
    v = verifier_for(feed, algorithms=("RS256",))
    other_alg = issuer.token(iss=ISS, aud=AUD, alg="RS384")
    assert outcome_of(v, other_alg) == "user_alg_not_allowed"
    assert feed.calls == 0


def test_a_wider_allow_list_accepts_the_other_rsa_algorithms(issuer: LocalIssuer) -> None:
    unpinned = {"keys": [{k: val for k, val in issuer.jwks()["keys"][0].items() if k != "alg"}]}  # a JWK naming no alg
    v = verifier_for(
        Feed(json.dumps(unpinned).encode()), algorithms=("RS256", "RS384", "RS512", "PS256", "PS384", "PS512")
    )
    for alg in ("RS384", "RS512", "PS256", "PS384", "PS512"):
        assert v.verify(issuer.token(iss=ISS, aud=AUD, alg=alg)).sub == "user-1"


@pytest.mark.parametrize("header", [{"alg": None}, {"alg": 5}, {"alg": ["RS256"]}, {}])
def test_a_missing_or_mistyped_alg_is_refused(
    issuer: LocalIssuer, verifier: UserTokenVerifier, header: dict[str, Any]
) -> None:
    now = int(time.time())
    body = {"iss": ISS, "aud": AUD, "sub": "u", "exp": now + 60}
    token = (_segment({"kid": issuer.kid} | header) + b"." + _segment(body) + b".c2ln").decode()
    assert outcome_of(verifier, token) == "user_alg_not_allowed"


def test_a_crit_header_is_refused(issuer: LocalIssuer, verifier: UserTokenVerifier) -> None:
    now = int(time.time())
    head = _segment({"alg": "RS256", "kid": issuer.kid, "crit": ["exp"], "exp": 1})
    token = (head + b"." + _segment({"iss": ISS, "aud": AUD, "sub": "u", "exp": now + 60}) + b".c2ln").decode()
    assert outcome_of(verifier, token) == "user_token_malformed"


def test_an_empty_signature_is_refused(verifier: UserTokenVerifier) -> None:
    assert outcome_of(verifier, "eyJhbGciOiJSUzI1NiJ9.e30.") == "user_signature_invalid"


@pytest.mark.parametrize("token", ["", "a", "a.b", "a.b.c", "....", "x" * 9000, "é.é.é"])
def test_garbage_is_malformed(verifier: UserTokenVerifier, feed: Feed, token: str) -> None:
    assert outcome_of(verifier, token) in {"user_token_malformed", "user_alg_not_allowed"}
    assert feed.calls == 0


# ---- key selection ---------------------------------------------------------------------------------------------


def test_ec_and_eddsa_tokens_verify_against_their_own_jwk() -> None:
    ec_key, ed_key = ec.generate_private_key(ec.SECP256R1()), ed25519.Ed25519PrivateKey.generate()
    jwks = {
        "keys": [
            json.loads(ECAlgorithm.to_jwk(ec_key.public_key())) | {"kid": "ec", "use": "sig"},
            json.loads(OKPAlgorithm.to_jwk(ed_key.public_key())) | {"kid": "ed", "use": "sig"},
        ]
    }
    v = verifier_for(Feed(json.dumps(jwks).encode()))
    now = int(time.time())
    body = {"iss": ISS, "aud": AUD, "sub": "u", "exp": now + 60}
    assert v.verify(jwt.encode(body, ec_key, algorithm="ES256", headers={"kid": "ec"})).sub == "u"
    assert v.verify(jwt.encode(body, ed_key, algorithm="EdDSA", headers={"kid": "ed"})).sub == "u"


def test_an_algorithm_that_does_not_fit_the_key_type_is_refused() -> None:
    ec_key = ec.generate_private_key(ec.SECP256R1())
    rsa_issuer = LocalIssuer(kid="rsa")
    jwks = {
        "keys": [
            rsa_issuer.jwks()["keys"][0],
            json.loads(ECAlgorithm.to_jwk(ec_key.public_key())) | {"kid": "ec", "use": "sig"},
        ]
    }
    v = verifier_for(Feed(json.dumps(jwks).encode()))
    now = int(time.time())
    body = {"iss": ISS, "aud": AUD, "sub": "u", "exp": now + 60}
    es256_with_rsa_kid = jwt.encode(body, ec_key, algorithm="ES256", headers={"kid": "rsa"})
    rs256_with_ec_kid = rsa_issuer.token(iss=ISS, aud=AUD, kid="ec")
    assert outcome_of(v, es256_with_rsa_kid) == "user_key_mismatch"
    assert outcome_of(v, rs256_with_ec_kid) == "user_key_mismatch"


def test_an_ec_curve_must_match_the_algorithm() -> None:
    p384 = ec.generate_private_key(ec.SECP384R1())
    jwks = {"keys": [json.loads(ECAlgorithm.to_jwk(p384.public_key())) | {"kid": "k", "use": "sig"}]}
    v = verifier_for(Feed(json.dumps(jwks).encode()))
    body = {"iss": ISS, "aud": AUD, "sub": "u", "exp": int(time.time()) + 60}
    token = jwt.encode(body, p384, algorithm="ES384", headers={"kid": "k"})
    assert outcome_of(v, token) == "user_alg_not_allowed"  # ES384 is not in the default allow-list
    wide = verifier_for(Feed(json.dumps(jwks).encode()), algorithms=("ES256", "ES384"))
    assert wide.verify(token).sub == "u"


def test_a_jwk_that_names_another_algorithm_is_refused(issuer: LocalIssuer, feed: Feed) -> None:
    jwks = {"keys": [issuer.jwks()["keys"][0] | {"alg": "RS384"}]}
    v = verifier_for(Feed(json.dumps(jwks).encode()), algorithms=("RS256", "RS384"))
    assert outcome_of(v, good(issuer)) == "user_key_mismatch"
    assert feed.calls == 0


def test_no_kid_works_only_with_exactly_one_signing_key(issuer: LocalIssuer) -> None:
    now = int(time.time())
    body = {"iss": ISS, "aud": AUD, "sub": "u", "exp": now + 60}
    no_kid = jwt.encode(body, issuer._private, algorithm="RS256")
    assert verifier_for(Feed(issuer.jwks_bytes())).verify(no_kid).sub == "u"
    other = LocalIssuer(kid="second")
    two = {"keys": [issuer.jwks()["keys"][0], other.jwks()["keys"][0]]}
    assert outcome_of(verifier_for(Feed(json.dumps(two).encode())), no_kid) == "user_kid_required"


def test_unknown_and_duplicate_kids_are_refused(issuer: LocalIssuer) -> None:
    v = verifier_for(Feed(issuer.jwks_bytes()))
    assert outcome_of(v, good(issuer, kid="nope")) == "user_kid_unknown"
    dup = {"keys": [issuer.jwks()["keys"][0], LocalIssuer(kid=issuer.kid).jwks()["keys"][0]]}
    assert outcome_of(verifier_for(Feed(json.dumps(dup).encode())), good(issuer)) == "user_kid_unknown"


def test_a_kid_that_is_not_a_string_is_malformed(issuer: LocalIssuer, verifier: UserTokenVerifier) -> None:
    body = {"iss": ISS, "aud": AUD, "sub": "u", "exp": int(time.time()) + 60}
    token = (_segment({"alg": "RS256", "kid": 5}) + b"." + _segment(body) + b".c2ln").decode()
    assert outcome_of(verifier, token) == "user_token_malformed"


def test_keys_that_are_not_for_verifying_are_ignored(issuer: LocalIssuer) -> None:
    pub = issuer.jwks()["keys"][0]
    junk = [
        {"kty": "oct", "kid": "sym", "k": "c2VjcmV0", "alg": "HS256"},
        pub | {"kid": "private", "d": "AQAB"},
        pub | {"kid": "enc", "use": "enc"},
        pub | {"kid": "ops", "key_ops": ["encrypt"]},
        pub | {"kid": "badalg", "alg": "HS256"},
        {"kty": "RSA", "kid": "broken", "n": "!!", "e": "AQAB"},
        "not even an object",
    ]
    v = verifier_for(Feed(json.dumps({"keys": [*junk, pub]}).encode()))
    assert v.verify(good(issuer)).sub == "user-1"
    for kid in ("sym", "private", "enc", "ops", "badalg", "broken"):
        assert outcome_of(v, good(issuer, kid=kid)) == "user_kid_unknown"


def test_a_jwks_of_only_unusable_keys_means_unavailable(issuer: LocalIssuer) -> None:
    only_junk = {"keys": [{"kty": "oct", "kid": "sym", "k": "c2VjcmV0"}]}
    assert outcome_of(verifier_for(Feed(json.dumps(only_junk).encode())), good(issuer)) == "user_jwks_unavailable"


# ---- the JWKS cache: ttl, rate limit, fail closed --------------------------------------------------------------


def test_the_jwks_is_cached(issuer: LocalIssuer, feed: Feed) -> None:
    v = verifier_for(feed)
    for _ in range(5):
        v.verify(good(issuer))
    assert feed.calls == 1


def test_the_cache_expires_after_the_ttl(issuer: LocalIssuer, feed: Feed) -> None:
    clock = Clock()
    v = verifier_for(feed, clock, jwks_ttl=300)
    v.verify(good(issuer))
    clock.now += 299
    v.verify(good(issuer))
    assert feed.calls == 1
    clock.now += 2
    v.verify(good(issuer))
    assert feed.calls == 2


def test_a_flood_of_unknown_kids_cannot_hammer_the_issuer(issuer: LocalIssuer, feed: Feed) -> None:
    clock = Clock()
    v = verifier_for(feed, clock, refetch_interval=30)
    v.verify(good(issuer))
    tokens = [good(issuer, kid=f"garbage-{n}") for n in range(200)]
    outcomes = {outcome_of(v, t) for t in tokens}
    assert outcomes == {"user_kid_unknown"}
    assert feed.calls == 1  # the legitimate fetch only: the flood landed inside the refetch interval
    clock.now += 31
    outcome_of(v, good(issuer, kid="garbage-late"))
    assert feed.calls == 2  # and one more once the interval has passed, however many tokens arrive
    for t in tokens:
        outcome_of(v, t)
    assert feed.calls == 2


def test_a_rotated_key_is_picked_up_by_one_rate_limited_refetch(issuer: LocalIssuer, feed: Feed) -> None:
    clock = Clock()
    v = verifier_for(feed, clock, refetch_interval=30)
    v.verify(good(issuer))
    rotated = LocalIssuer(kid="rotated")
    feed.body = json.dumps({"keys": [issuer.jwks()["keys"][0], rotated.jwks()["keys"][0]]}).encode()
    assert outcome_of(v, good(rotated)) == "user_kid_unknown"  # inside the interval: no refetch yet
    clock.now += 31
    assert v.verify(good(rotated)).sub == "user-1"


def test_an_unreachable_issuer_fails_closed(issuer: LocalIssuer, feed: Feed) -> None:
    feed.body = OSError("connection refused")
    clock = Clock()
    v = verifier_for(feed, clock, refetch_interval=30)
    assert outcome_of(v, good(issuer)) == "user_jwks_unavailable"
    assert outcome_of(v, good(issuer)) == "user_jwks_unavailable"
    assert feed.calls == 1  # a failed fetch counts as an attempt too
    feed.body = issuer.jwks_bytes()
    clock.now += 31
    assert v.verify(good(issuer)).sub == "user-1"


def test_a_cached_key_survives_an_outage_for_max_stale_and_no_longer(issuer: LocalIssuer, feed: Feed) -> None:
    clock = Clock()
    v = verifier_for(feed, clock, jwks_ttl=300, refetch_interval=30, max_stale=3600)
    v.verify(good(issuer))
    feed.body = OSError("down")
    clock.now += 600  # past the ttl: it tries, fails, and serves the cached key
    assert v.verify(good(issuer)).sub == "user-1"
    assert outcome_of(v, good(issuer, kid="other")) == "user_jwks_unavailable"  # a key it never had: closed
    clock.now += 3600  # past max_stale
    assert outcome_of(v, good(issuer)) == "user_jwks_unavailable"


def test_a_bad_jwks_never_replaces_a_good_one(issuer: LocalIssuer, feed: Feed) -> None:
    clock = Clock()
    v = verifier_for(feed, clock, jwks_ttl=60, refetch_interval=10)
    v.verify(good(issuer))
    for broken in (b"not json", b'{"keys": []}', b'{"nope": 1}', b"[]"):
        feed.body = broken
        clock.now += 61
        assert v.verify(good(issuer)).sub == "user-1"  # still the old key, within max_stale


def test_an_oversized_response_is_refused_even_from_a_custom_fetcher(issuer: LocalIssuer, feed: Feed) -> None:
    v = verifier_for(feed, max_jwks_bytes=100)
    assert outcome_of(v, good(issuer)) == "user_jwks_unavailable"


def test_concurrent_first_requests_share_one_fetch(issuer: LocalIssuer) -> None:
    gate = threading.Event()
    calls: list[int] = []

    def slow(url: str) -> bytes:
        calls.append(1)
        gate.wait(1)
        return issuer.jwks_bytes()

    v = UserTokenVerifier(ISS, AUD, URL, fetch=slow)
    token = good(issuer)
    results: list[str] = []
    threads = [threading.Thread(target=lambda: results.append(v.verify(token).sub)) for _ in range(8)]
    for t in threads:
        t.start()
    time.sleep(0.05)
    gate.set()
    for t in threads:
        t.join(5)
    assert results == ["user-1"] * 8
    assert len(calls) == 1


# ---- the URL policy --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://idp.test/jwks",
        "http://127.0.0.1:9/jwks",  # loopback, but not asked for
        "ftp://idp.test/jwks",
        "file:///etc/passwd",
        "https://user:pw@idp.test/jwks",
        "https:///jwks",
        "idp.test/jwks",
        "",
    ],
)
def test_jwks_urls_must_be_https(url: str) -> None:
    with pytest.raises(ValueError, match="jwks_url"):
        UserTokenVerifier(ISS, AUD, url)


@pytest.mark.parametrize("url", ["http://idp.test/jwks", "http://10.0.0.1/jwks", "http://localhost.evil.test/jwks"])
def test_plain_http_is_loopback_only_even_when_allowed(url: str) -> None:
    with pytest.raises(ValueError, match="jwks_url"):
        UserTokenVerifier(ISS, AUD, url, allow_insecure_loopback=True)


@pytest.mark.parametrize("url", ["http://127.0.0.1:8080/jwks", "http://localhost:8080/jwks", "http://[::1]:8080/jwks"])
def test_plain_http_loopback_is_allowed_with_the_flag(url: str) -> None:
    assert UserTokenVerifier(ISS, AUD, url, allow_insecure_loopback=True).jwks_url == url


@pytest.mark.parametrize(
    "kw",
    [{"leeway": -1}, {"leeway": 301}, {"jwks_ttl": 0}, {"timeout": 0}, {"refetch_interval": -1}, {"max_jwks_bytes": 0}],
)
def test_bad_numbers_are_refused(kw: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="must"):
        UserTokenVerifier(ISS, AUD, URL, **kw)


def test_empty_issuer_or_audience_is_refused() -> None:
    with pytest.raises(ValueError, match="empty"):
        UserTokenVerifier("", AUD, URL)
    with pytest.raises(ValueError, match="empty"):
        UserTokenVerifier(ISS, "", URL)


# ---- the real fetch, against a loopback server -----------------------------------------------------------------


class Server:
    def __init__(self, handler: Callable[[http.server.BaseHTTPRequestHandler], None]) -> None:
        outer = handler

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                outer(self)

            def log_message(self, *_: object) -> None:
                return None

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}/jwks"
        self.thread = threading.Thread(target=lambda: self.httpd.serve_forever(poll_interval=0.01), daemon=True)

    def __enter__(self) -> Server:
        self.thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def answer(body: bytes, status: int = 200, headers: dict[str, str] | None = None) -> Callable[[Any], None]:
    def handle(h: http.server.BaseHTTPRequestHandler) -> None:
        h.send_response(status)
        for k, val in (headers or {}).items():
            h.send_header(k, val)
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)

    return handle


@pytest.fixture
def loopback(issuer: LocalIssuer) -> Iterator[Callable[..., Server]]:
    servers: list[Server] = []

    def start(handler: Callable[[Any], None]) -> Server:
        s = Server(handler).__enter__()
        servers.append(s)
        return s

    yield start
    for s in servers:
        s.__exit__()


def over_http(url: str, **kw: Any) -> UserTokenVerifier:
    return UserTokenVerifier(ISS, AUD, url, allow_insecure_loopback=True, **kw)


def test_the_real_fetch_reads_a_jwks(issuer: LocalIssuer, loopback: Callable[..., Server]) -> None:
    server = loopback(answer(issuer.jwks_bytes()))
    assert over_http(server.url).verify(good(issuer)).sub == "user-1"


def test_the_real_fetch_refuses_a_redirect(issuer: LocalIssuer, loopback: Callable[..., Server]) -> None:
    target = loopback(answer(issuer.jwks_bytes()))
    server = loopback(answer(b"", 302, {"Location": target.url}))
    assert outcome_of(over_http(server.url), good(issuer)) == "user_jwks_unavailable"


def test_the_real_fetch_refuses_a_non_200_and_an_oversized_body(
    issuer: LocalIssuer, loopback: Callable[..., Server]
) -> None:
    refused = loopback(answer(issuer.jwks_bytes(), 503))
    assert outcome_of(over_http(refused.url), good(issuer)) == "user_jwks_unavailable"
    huge = loopback(answer(b"x" * 5000))
    assert outcome_of(over_http(huge.url, max_jwks_bytes=1000), good(issuer)) == "user_jwks_unavailable"
    no_content = loopback(answer(b"", 204))
    assert outcome_of(over_http(no_content.url), good(issuer)) == "user_jwks_unavailable"


def test_the_real_fetch_times_out(issuer: LocalIssuer, loopback: Callable[..., Server]) -> None:
    def stall(h: http.server.BaseHTTPRequestHandler) -> None:
        time.sleep(1.0)

    server = loopback(stall)
    started = time.monotonic()
    assert outcome_of(over_http(server.url, timeout=0.2), good(issuer)) == "user_jwks_unavailable"
    assert time.monotonic() - started < 0.9


def test_a_dead_port_fails_closed(issuer: LocalIssuer) -> None:
    assert outcome_of(over_http("http://127.0.0.1:1/jwks", timeout=0.5), good(issuer)) == "user_jwks_unavailable"


# ---- the token never leaks ------------------------------------------------------------------------------------


def test_the_token_is_never_logged_or_put_in_an_error(
    issuer: LocalIssuer, feed: Feed, caplog: pytest.LogCaptureFixture
) -> None:
    v = verifier_for(feed)
    bad = good(issuer, iss="https://evil.test/", claims={"groups": "x"})
    feed.body = OSError("down")
    with caplog.at_level(logging.DEBUG), pytest.raises(UserTokenError) as e:
        v.verify(bad)
    assert bad not in caplog.text
    assert bad.split(".")[1] not in caplog.text
    assert bad not in str(e.value)
    assert e.value.args == (e.value.outcome,)
    assert e.value.__cause__ is None


# ---- the optional extra ----------------------------------------------------------------------------------------


def test_without_the_extra_the_import_error_names_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "jwt", None)  # what `import jwt` sees when PyJWT is not installed
    monkeypatch.delitem(sys.modules, "warden.user")
    with pytest.raises(ImportError, match=r"warden\[user\]"):
        importlib.import_module("warden.user")
