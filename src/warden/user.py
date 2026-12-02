"""End-user context: verify the OIDC token of the person a calling service is acting for. Optional: `warden[user]`.

A service key says which *service* is calling. When that service forwards a request on behalf of a signed-in person, the
person's own token (a JWT from the identity provider) travels in the `X-User-Token` header next to the service's key,
and this module checks it. The key is still checked first, by `warden.fastapi.ServiceAuth`; a key may forward users only
if its entry in the keys file says `acts_for_users: true`.

    from warden.user import UserTokenVerifier

    verifier = UserTokenVerifier(
        issuer="https://idp.example.com/application/o/app/",
        audience="my-client-id",
        jwks_url="https://idp.example.com/application/o/app/jwks/",
    )

    @app.get("/v1/me")
    def me(
        who: Annotated[Principal, Depends(auth.require("items:read"))],  # the calling service and its grant
        user: Annotated[User, Depends(auth.require_user(verifier))],  # the person it acts for
    ) -> dict[str, object]: ...

`verifier.verify(token)` is also usable on its own (no FastAPI needed): it returns a `User` or raises `UserTokenError`.

What is checked, in this order, and all of it before the token is trusted for anything:

1. **Header, before any key is fetched or any signature checked.** The token must be three base64url segments of at most
   8 KiB, with no `crit` header. The header `alg` must be in the configured allow-list. The allow-list can only hold
   asymmetric algorithms (RS256/384/512, PS256/384/512, ES256/384/512, EdDSA): `none` and every `HS*` are refused when
   the verifier is built and, were one to appear in a header, again here. A symmetric algorithm would let anyone who
   knows the key verify, and so forge, tokens; with the public JWKS as the only key material that is the classic
   algorithm-confusion attack, so the door is closed outright rather than guarded.
2. **Key.** The JWKS is fetched from `jwks_url` (https; see below) and cached. The token's `kid` selects the key. A
   token without a `kid` is accepted only when the JWKS has exactly one signing key. The key's type must fit the
   algorithm (`RSA` for RS/PS, `EC` on the matching curve for ES, `OKP` Ed25519 or Ed448 for EdDSA), and a JWK that
   names an `alg` must name the header's.
3. **Signature and claims.** `iss` equals `issuer` exactly. `aud` (a string or a list) contains `audience` exactly.
   `exp`, `iss`, `aud` and `sub` are required. `exp`, `nbf` and `iat` are checked with `leeway` seconds (default 30).
4. **Shape.** `sub` is a non-empty string. `username` is `preferred_username` (a string) or, when that is absent or
   empty, `sub`. `groups` is the `groups_claim` claim as a tuple of strings, `()` when the claim is missing, and an
   error for anything else (a bare string, a list holding a number, `null`): it is never coerced.

JWKS fetch policy: `https` only (plain `http` only for a loopback host and only with `allow_insecure_loopback=True`,
which exists for tests), no credentials in the URL, redirects refused, `timeout` seconds in total (default 3, a hard
deadline: the fetch runs in a worker the caller waits for at most that long), at most
`max_jwks_bytes` bytes (default 256 KiB), certificates verified by the platform's default trust store. Keys are cached
for `jwks_ttl` seconds (default 300), and no lock is held while the issuer is being asked. A token naming a `kid`
the cache doesn't hold triggers at most one refetch per
`refetch_interval` seconds (default 30), and a failed fetch counts as an attempt, so a flood of garbage `kid`s, or an
issuer that is down, cannot make the service hammer it. If the issuer is unreachable, a cached key that matches is still
used for up to `max_stale` seconds (default 3600) after it was fetched; beyond that, or when no cached key matches, the
token is refused: the verifier fails closed. A JWKS with no usable key never replaces a good one.

Failures raise `UserTokenError`, whose `outcome` is a short bounded word (`user_token_expired`, `user_issuer_invalid`,
...) for the access log and nothing else: `warden.fastapi` answers every one of them with the same `401 unauthorized`
(a route may ask for 503 on `user_jwks_unavailable` alone, see `ServiceAuth.require_user`). The token itself is never
logged, never placed in an exception message and never stored.

Replay: a bearer token is valid until `exp`, for whoever holds it. Nothing here binds it to the calling service or to a
single request, so a service that sees a user's token can use it until it expires. Keep identity-provider token
lifetimes short (minutes), and read the threat model in the README before granting `acts_for_users`.

Recency: `verify(token, max_age_s=...)` additionally refuses a token the identity provider issued (`iat`) more than
`max_age_s` seconds ago, or one with no `iat`, however far away its `exp` is. It narrows the replay window for one
call, for the operation that wants a freshly authenticated person. It is recency, not one-time use: the same token can
be presented as often as you like inside the window. The rule is on `verify`.
"""

from __future__ import annotations

import http.client
import json
import logging
import math
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from ipaddress import ip_address
from typing import Any, Final, Literal

from warden.keys import USER_TOKEN_HEADER, has_unsafe_chars

try:
    import jwt
    from jwt.algorithms import has_crypto
except ImportError as e:  # pragma: no cover - exercised by the clean-venv check in CI, not by the suite
    raise ImportError(
        "warden.user needs the `user` extra: pip install 'warden[user]' (it adds PyJWT and cryptography)"
    ) from e

if not has_crypto:  # PyJWT without cryptography verifies HMAC only, which this module refuses
    raise ImportError("warden.user needs the `user` extra: pip install 'warden[user]' (cryptography is missing)")

__all__ = [
    "ALLOWED_ALGORITHMS",
    "DEFAULT_ALGORITHMS",
    "USER_TOKEN_HEADER",
    "User",
    "UserOutcome",
    "UserTokenError",
    "UserTokenVerifier",
]

log = logging.getLogger("warden.user")

ALLOWED_ALGORITHMS: Final = frozenset(
    {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
)
DEFAULT_ALGORITHMS: Final = ("RS256", "ES256", "EdDSA")  # what identity providers sign with; widen on purpose
_EC_CURVES: Final = {"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}
_OKP_CURVES: Final = frozenset({"Ed25519", "Ed448"})
_REQUIRED_CLAIMS: Final = ["exp", "iss", "aud", "sub"]
MAX_TOKEN_CHARS = 8192
MAX_JWKS_KEYS = 64
MIN_RSA_BITS = 2048
MAX_LEEWAY = 300.0
_IAT_BOUND = 2**62  # an `iat` this far from the epoch is garbage either way; the clamp keeps float arithmetic safe
_READ_CHUNK = 16384
_WAIT_MARGIN = 1.0  # extra seconds a caller waits for someone else's fetch beyond the fetch deadline

# The outcome words used more than twice, as constants (the Literal below is the one list of all of them).
_MALFORMED: Final = "user_token_malformed"
_CLAIMS: Final = "user_claims_invalid"
_JWKS_DOWN: Final = "user_jwks_unavailable"
_BAD_ISS: Final = "user_issuer_invalid"
_BAD_AUD: Final = "user_audience_invalid"
_NOT_YET: Final = "user_token_not_yet_valid"

UserOutcome = Literal[
    "user_token_malformed",
    "user_alg_not_allowed",
    "user_kid_required",
    "user_kid_unknown",
    "user_jwks_unavailable",
    "user_key_mismatch",
    "user_signature_invalid",
    "user_token_expired",
    "user_token_not_yet_valid",
    "user_issuer_invalid",
    "user_audience_invalid",
    "user_claims_invalid",
    "user_token_too_old",
    "user_iat_missing",
]

# PyJWT's exceptions, most specific first, mapped to the bounded outcome words.
_DECODE_ERRORS: Final[tuple[tuple[type[Exception], UserOutcome], ...]] = (
    (jwt.ExpiredSignatureError, "user_token_expired"),
    (jwt.ImmatureSignatureError, _NOT_YET),
    (jwt.InvalidSignatureError, "user_signature_invalid"),
    (jwt.InvalidIssuerError, _BAD_ISS),
    (jwt.InvalidAudienceError, _BAD_AUD),
    (jwt.DecodeError, _MALFORMED),
    (jwt.PyJWTError, _CLAIMS),
)


class UserTokenError(Exception):
    """The user's token was refused. `outcome` says why in one bounded word (for the access log); the message is that
    word and nothing else, so it can be logged anywhere without leaking the token or the claims."""

    def __init__(self, outcome: UserOutcome) -> None:
        super().__init__(outcome)
        self.outcome: UserOutcome = outcome


@dataclass(frozen=True, slots=True)
class User:
    """The verified end user. `sub` is the identity provider's stable subject id (use it as the key); `username` is
    `preferred_username`, or `sub` when the token has none; `groups` are the strings in the groups claim.

    `iat` is when the identity provider issued the token, in whole seconds since the epoch (the floor of the claim when
    it is fractional, so an age worked out from it is never smaller than the true one), or None when the token carries
    no `iat` or the User was built by hand. It is the last field, so a positional `User(sub, username, groups)` still
    works, and it is **left out of `==` and the hash**: two Users are the same person whenever `sub`, `username` and
    `groups` agree, which keeps 0.4-era comparisons true."""

    sub: str
    username: str
    groups: tuple[str, ...]
    iat: int | None = field(default=None, compare=False)


# ---- JWKS ---------------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Jwk:
    kid: str | None
    alg: str | None  # the JWK's own `alg`, if it names one
    kty: str
    crv: str | None
    key: Any  # the public key object


def _signing_key(item: object) -> _Jwk | None:
    """One JWKS entry as a verification key, or None if it is not one (symmetric, private, encryption-only, weak,
    unparsable). Skipping is deliberate: a provider's JWKS may hold keys this module has no business using."""
    if not isinstance(item, dict) or item.get("kty") not in {"RSA", "EC", "OKP"} or "d" in item:
        return None
    kid, alg, ops = item.get("kid"), item.get("alg"), item.get("key_ops")
    if item.get("use", "sig") != "sig" or (ops is not None and (not isinstance(ops, list) or "verify" not in ops)):
        return None
    if not (kid is None or isinstance(kid, str)) or not (alg is None or alg in ALLOWED_ALGORITHMS):
        return None
    try:
        key = jwt.PyJWK(item).key
    except (jwt.PyJWTError, ValueError, TypeError, KeyError):
        return None
    if item["kty"] == "RSA" and getattr(key, "key_size", 0) < MIN_RSA_BITS:
        return None
    return _Jwk(kid, alg, item["kty"], item.get("crv"), key)


def parse_jwks(raw: bytes) -> tuple[_Jwk, ...]:
    """The usable verification keys of a JWKS document. ValueError if it isn't one or holds no usable key."""
    try:
        doc = json.loads(raw)
    except RecursionError:
        raise ValueError("JWKS document is nested too deeply") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("keys"), list):
        raise ValueError("not a JWKS document")
    keys = tuple(k for item in doc["keys"][:MAX_JWKS_KEYS] if (k := _signing_key(item)) is not None)
    if not keys:
        raise ValueError("the JWKS holds no usable signing key")
    return keys


@dataclass(frozen=True, slots=True)
class _Snapshot:
    at: float
    keys: tuple[_Jwk, ...]

    def select(self, kid: str | None) -> _Jwk | None:
        """The key for `kid`; with no kid, the only key. A kid held by two keys is ambiguous, so it matches none."""
        if kid is None:
            if len(self.keys) != 1:
                raise UserTokenError("user_kid_required")
            return self.keys[0]
        hits = [k for k in self.keys if k.kid == kid]
        return hits[0] if len(hits) == 1 else None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(  # noqa: PLR0917 - the signature is urllib's
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None  # urllib then raises HTTPError for the 3xx: a JWKS URL that moves is a configuration error


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def check_jwks_url(url: str, allow_insecure_loopback: bool) -> str:
    """https only; http only for a loopback host when asked for; no credentials in the URL. Returns the URL."""
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    if parts.username is not None or parts.password is not None or not host:
        raise ValueError("jwks_url must have a host and no credentials")
    if parts.scheme == "https":
        return url
    if parts.scheme == "http" and allow_insecure_loopback and _is_loopback(host):
        return url
    raise ValueError("jwks_url must be https (plain http only for a loopback host, with allow_insecure_loopback=True)")


class _HttpFetcher:
    """GET the JWKS with a size cap, never following a redirect. It reads one chunk at a time and checks a total
    deadline between chunks; `_JwksCache` also enforces the deadline from outside, so a server that trickles bytes or
    stalls in the headers cannot hold a caller longer than `timeout` seconds plus a margin."""

    def __init__(self, timeout: float, max_bytes: int) -> None:
        self.timeout, self.max_bytes = timeout, max_bytes

    def __call__(self, url: str) -> bytes:
        loopback = urllib.parse.urlsplit(url).scheme == "http"
        # A proxy has no business between the service and its own loopback; for https the process environment applies.
        handlers: list[Any] = [_NoRedirect()] + ([urllib.request.ProxyHandler({})] if loopback else [])
        opener = urllib.request.build_opener(*handlers)
        request = urllib.request.Request(url, headers={"Accept": "application/json"})  # noqa: S310 - scheme checked
        deadline = time.monotonic() + self.timeout
        with opener.open(request, timeout=self.timeout) as response:
            if response.status != http.HTTPStatus.OK:
                raise OSError(f"JWKS fetch answered {response.status}")
            body = b""
            # read1 returns what one receive gave; read(n) would block until n bytes and so never reach the check.
            while chunk := response.read1(_READ_CHUNK):
                body += chunk
                if len(body) > self.max_bytes:
                    raise OSError("JWKS response is over the size cap")
                if time.monotonic() > deadline:
                    raise OSError("JWKS fetch ran past its deadline")
            return body


class _JwksCache:
    """The keys of one JWKS URL, with the fetch policy described in the module docstring.

    Reads of a fresh snapshot take no lock. A refresh runs with **no lock held across the network call**: one caller
    becomes the leader and fetches (in a worker thread it waits for at most `deadline` seconds, so the deadline is hard
    whatever the server does), everyone else either uses a usable cached key straight away or waits, bounded, for that
    one fetch. A flood of requests therefore causes one fetch, and a slow issuer blocks only the requests that have no
    key to use."""

    def __init__(
        self,
        url: str,
        fetch: Callable[[str], bytes],
        *,
        ttl: float,
        refetch_interval: float,
        max_stale: float,
        max_bytes: int,
        deadline: float,
        clock: Callable[[], float],
    ) -> None:
        self._url, self._fetch, self._clock = url, fetch, clock
        self._ttl, self._interval, self._max_stale, self._max_bytes = ttl, refetch_interval, max_stale, max_bytes
        self._deadline = deadline
        self._lock = threading.Lock()  # guards the fields below; never held while fetching
        self._snapshot: _Snapshot | None = None
        self._last_attempt: float | None = None
        self._last_ok = False
        self._inflight: threading.Event | None = None

    def get(self, kid: str | None) -> _Jwk:
        snapshot = self._snapshot
        if snapshot is not None and self._clock() - snapshot.at < self._ttl and (found := snapshot.select(kid)):
            return found
        return self._refresh(kid)

    def _refresh(self, kid: str | None) -> _Jwk:
        with self._lock:
            now = self._clock()
            leader = self._inflight is None and (
                self._last_attempt is None or now - self._last_attempt >= self._interval
            )
            if leader:
                self._inflight, self._last_attempt = threading.Event(), now
            done = self._inflight
            usable = None if leader else self._usable(kid, now)
        if leader:
            self._attempt(now)
        elif usable is not None:
            return usable  # a fetch is running (or was just tried): the key we already hold is good enough
        elif done is not None:
            done.wait(self._deadline + _WAIT_MARGIN)
        with self._lock:
            return self._pick(kid, self._clock())

    def _usable(self, kid: str | None, now: float) -> _Jwk | None:
        snapshot = self._snapshot
        if snapshot is None or now - snapshot.at >= self._max_stale:
            return None
        return snapshot.select(kid)

    def _pick(self, kid: str | None, now: float) -> _Jwk:
        snapshot = self._snapshot
        if snapshot is None or now - snapshot.at >= self._max_stale:
            raise UserTokenError(_JWKS_DOWN)
        if (found := snapshot.select(kid)) is None:
            raise UserTokenError("user_kid_unknown" if self._last_ok else _JWKS_DOWN)
        return found

    def _attempt(self, now: float) -> None:
        """The leader's fetch, outside the lock; the swap and the release of the waiters are inside it."""
        snapshot: _Snapshot | None = None
        try:
            raw = self._fetch_within_deadline()
            if len(raw) > self._max_bytes:
                raise ValueError("JWKS response is over the size cap")
            snapshot = _Snapshot(now, parse_jwks(raw))
        except (OSError, ValueError, http.client.HTTPException) as e:
            log.warning("JWKS fetch for %s failed (%s)", urllib.parse.urlsplit(self._url).netloc, type(e).__name__)
        finally:
            with self._lock:
                if snapshot is not None:
                    self._snapshot = snapshot
                self._last_ok = snapshot is not None
                done, self._inflight = self._inflight, None
            if done is not None:
                done.set()

    def _fetch_within_deadline(self) -> bytes:
        """Run the fetch in a worker and give up on it after `deadline` seconds: the caller is released on time even if
        the fetch is stuck where no timeout reaches it. An abandoned worker ends when its own socket gives up."""
        box: dict[str, Any] = {}

        def work() -> None:
            try:
                box["raw"] = self._fetch(self._url)
            except Exception as e:
                box["error"] = e

        worker = threading.Thread(target=work, name="warden-jwks-fetch", daemon=True)
        worker.start()
        worker.join(self._deadline)
        if worker.is_alive():
            raise OSError("JWKS fetch ran past its deadline")
        if "error" in box:
            raise box["error"]
        raw: bytes = box["raw"]
        return raw


# ---- the verifier -------------------------------------------------------------------------------------------------


def _outcome_of(error: Exception) -> UserOutcome:
    return next(outcome for exc, outcome in _DECODE_ERRORS if isinstance(error, exc))


def _check_algorithms(algorithms: Sequence[str]) -> tuple[str, ...]:
    algs = tuple(algorithms)
    if not algs:
        raise ValueError("algorithms must not be empty")
    if bad := sorted(set(algs) - ALLOWED_ALGORITHMS):
        raise ValueError(
            f"algorithm(s) {', '.join(map(repr, bad))} not allowed: only asymmetric signatures "
            f"({', '.join(sorted(ALLOWED_ALGORITHMS))}); `none` and HS* are refused"
        )
    return algs


def check_max_age_s(value: object) -> float:
    """`value` as a validated token-age limit in seconds: a positive finite int or float. ValueError for anything else
    (zero, negative, NaN, infinity, a bool, a string): a limit that quietly means "no limit" is worse than an error."""
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value) or value <= 0:
        raise ValueError("max_age_s must be a positive, finite number of seconds")
    return float(value)


def _issued_at(claims: Mapping[str, Any]) -> float | None:
    """The `iat` claim as a number, None when absent. It must be a real number: PyJWT also takes `true` and `"123"`,
    which have no business in an issue time, so they are refused here (`user_claims_invalid`)."""
    if "iat" not in claims:
        return None
    iat = claims["iat"]
    if isinstance(iat, bool) or not isinstance(iat, int | float):
        raise UserTokenError(_CLAIMS)
    if isinstance(iat, float) and not math.isfinite(iat):
        raise UserTokenError(_CLAIMS)
    # An int can be arbitrarily large in JSON and a float reaches 1e308: clamp both before any further arithmetic, so
    # `User.iat` is never more than 19 digits.
    return float(max(-_IAT_BOUND, min(iat, _IAT_BOUND)))


def _key_fits(alg: str, jwk: _Jwk) -> bool:
    """The key's type (and curve) is the one `alg` signs with, and the JWK does not claim a different algorithm."""
    if jwk.alg is not None and jwk.alg != alg:
        return False
    if alg in _EC_CURVES:
        return jwk.kty == "EC" and jwk.crv == _EC_CURVES[alg]
    if alg == "EdDSA":
        return jwk.kty == "OKP" and jwk.crv in _OKP_CURVES
    return jwk.kty == "RSA"  # RS* and PS*


class UserTokenVerifier:
    """Verifies an end user's OIDC JWT against the identity provider's JWKS. See the module docstring for the checks.

    `issuer` and `audience` are compared to the token's `iss` and `aud` exactly (no normalising, no trailing-slash
    forgiveness). `jwks_url` is the provider's JWKS endpoint. `groups_claim` names the claim holding group names.
    `algorithms` is the allow-list for the header `alg`; it may only hold asymmetric algorithms (ValueError otherwise).
    `leeway` seconds (0 to 300) of clock skew are tolerated on `exp`, `nbf` and `iat`.

    `verify(token, max_age_s=None)` can also demand a recent token: see `verify`.

    Keyword-only: `jwks_ttl`, `refetch_interval`, `max_stale`, `timeout` (seconds) and `max_jwks_bytes` set the fetch
    policy; `allow_insecure_loopback` permits a plain-http loopback JWKS URL, for tests only; `fetch` replaces the
    network call with `fetch(url) -> bytes` (a test fixture, or a client with a proxy or mTLS); `clock` is a monotonic
    clock for the JWKS cache, injectable for tests; `wall_clock` is the epoch clock (`time.time`) that `max_age_s` is
    measured on, also injectable. `exp`, `nbf` and `iat` themselves are checked by PyJWT against the system clock, so
    an injected `wall_clock` that runs behind the system clock lengthens the age window by the difference (and one
    that runs ahead shortens it): in production leave the default.
    Thread-safe. `verify` may block for up to `timeout` seconds when it has to fetch."""

    # Six positional parameters are the documented signature and the rest are keyword-only knobs: S107 is suppressed.
    def __init__(  # noqa: PLR0917 - positional order is the documented signature
        self,  # NOSONAR(S107)
        issuer: str,
        audience: str,
        jwks_url: str,
        groups_claim: str = "groups",
        algorithms: Sequence[str] = DEFAULT_ALGORITHMS,
        leeway: float = 30.0,
        *,
        jwks_ttl: float = 300.0,
        refetch_interval: float = 30.0,
        max_stale: float = 3600.0,
        timeout: float = 3.0,
        max_jwks_bytes: int = 262144,
        allow_insecure_loopback: bool = False,
        fetch: Callable[[str], bytes] | None = None,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        if not issuer or not audience or not groups_claim:
            raise ValueError("issuer, audience and groups_claim must not be empty")
        if not 0 <= leeway <= MAX_LEEWAY:
            raise ValueError(f"leeway must be between 0 and {MAX_LEEWAY:g} seconds")
        if min(jwks_ttl, refetch_interval, max_stale, timeout) <= 0 or max_jwks_bytes <= 0:
            raise ValueError("jwks_ttl, refetch_interval, max_stale, timeout and max_jwks_bytes must be positive")
        self.issuer, self.audience, self.groups_claim, self.leeway = issuer, audience, groups_claim, float(leeway)
        self._wall_clock = wall_clock
        self.refetch_interval = float(refetch_interval)
        self.algorithms = _check_algorithms(algorithms)
        self.jwks_url = check_jwks_url(jwks_url, allow_insecure_loopback)
        self._jwks = _JwksCache(
            self.jwks_url,
            fetch or _HttpFetcher(timeout, max_jwks_bytes),
            ttl=jwks_ttl,
            refetch_interval=refetch_interval,
            max_stale=max_stale,
            max_bytes=max_jwks_bytes,
            deadline=timeout,
            clock=clock,
        )

    def verify(self, token: str, max_age_s: float | None = None) -> User:
        """The `User` the token is for, or `UserTokenError`. Nothing is trusted before the algorithm and key are
        checked, and nothing about the token reaches a log or an exception message.

        `max_age_s` (default None: no age check, exactly 0.4) refuses a token the identity provider issued too long
        ago. It must be a positive finite int or float, else ValueError before the token is looked at. The rule, once
        the signature and every other claim have verified:

        * `iat` is read as a real number (an int or a float; a bool, a string, NaN or infinity is
          `user_claims_invalid`). No `iat` at all is `user_iat_missing`.
        * `now` is `wall_clock()`. An `iat` later than `now + leeway` is `user_token_not_yet_valid`, as it already is
          without `max_age_s`; one inside the leeway counts as age 0, never as a negative age that would lengthen the
          window.
        * `age = now - iat`. `age > max_age_s` is `user_token_too_old`, whatever `exp` says; `age == max_age_s` passes.
          The leeway is **not** added to `max_age_s`: an identity provider whose clock runs behind yours by `s` seconds
          shortens the window by `s`, so give a short limit some headroom.

        This is recency, not one-time use. `iat` is the identity provider's issue time and nothing records that the
        token was already presented, so the same token passes as often as you like until it is `max_age_s` old."""
        limit = None if max_age_s is None else check_max_age_s(max_age_s)
        try:
            alg, kid = self._header(token)
            jwk = self._jwks.get(kid)
            if not _key_fits(alg, jwk):
                raise UserTokenError("user_key_mismatch")
            claims = self._claims(token, alg, jwk)
            iat = _issued_at(claims)
            if limit is not None:
                self._check_age(iat, limit)
            return self._user(claims, None if iat is None else math.floor(iat))
        except RecursionError:  # a header or payload nested thousands deep: a bad token, not a server error
            raise UserTokenError(_MALFORMED) from None

    def _check_age(self, iat: float | None, limit: float) -> None:
        if iat is None:
            raise UserTokenError("user_iat_missing")
        now = self._wall_clock()
        if iat > now + self.leeway:
            raise UserTokenError(_NOT_YET)
        if now - iat > limit:
            raise UserTokenError("user_token_too_old")

    def _header(self, token: str) -> tuple[str, str | None]:
        if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_CHARS:
            raise UserTokenError(_MALFORMED)
        try:
            # Only alg and kid are read here to pick the key; every claim goes through jwt.decode with the signature
            # verified in _claims.
            header = jwt.get_unverified_header(token)  # NOSONAR(S5659)
        except jwt.PyJWTError:
            raise UserTokenError(_MALFORMED) from None
        alg, kid = header.get("alg"), header.get("kid")
        if "crit" in header or not (kid is None or isinstance(kid, str)):
            raise UserTokenError(_MALFORMED)
        if not isinstance(alg, str) or alg not in self.algorithms:
            raise UserTokenError("user_alg_not_allowed")
        return alg, kid

    def _claims(self, token: str, alg: str, jwk: _Jwk) -> Mapping[str, Any]:
        try:
            claims: Mapping[str, Any] = jwt.decode(
                token,
                jwk.key,
                algorithms=[alg],
                audience=self.audience,
                issuer=self.issuer,
                leeway=self.leeway,
                options={"require": _REQUIRED_CLAIMS},
            )
        except jwt.PyJWTError as e:
            raise UserTokenError(_outcome_of(e)) from None
        self._check_iss_aud(claims)
        return claims

    def _check_iss_aud(self, claims: Mapping[str, Any]) -> None:
        """Exact `iss` and `aud`, independent of the library. PyJWT 2.10.0 accepted an issuer that was merely a
        substring of the configured one (GHSA-75c5-xw7c-p5pm, CVE-2024-53861, fixed in 2.10.1); this keeps the
        guarantee true whatever a future or an older library does."""
        if claims.get("iss") != self.issuer:
            raise UserTokenError(_BAD_ISS)
        aud = claims.get("aud")
        if not (aud == self.audience or (isinstance(aud, list) and self.audience in aud)):
            raise UserTokenError(_BAD_AUD)

    def _user(self, claims: Mapping[str, Any], iat: int | None) -> User:
        sub, name = claims.get("sub"), claims.get("preferred_username")
        if not isinstance(sub, str) or not sub or not (name is None or isinstance(name, str)):
            raise UserTokenError(_CLAIMS)
        groups: object = claims.get(self.groups_claim, [])  # missing means no groups; anything else must be a list
        if not isinstance(groups, list) or not all(isinstance(x, str) for x in groups):
            raise UserTokenError(_CLAIMS)
        # A control character or line separator in anything that ends up in a log line, a prompt or a header could
        # forge one: refuse the token rather than carry it.
        if any(has_unsafe_chars(x) for x in (sub, name or "", *groups)):
            raise UserTokenError(_CLAIMS)
        return User(sub=sub, username=name or sub, groups=tuple(groups), iat=iat)
