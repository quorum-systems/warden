"""FastAPI integration: the server half of the Quorum service standard. Install with the `server` extra.

    auth = ServiceAuth(prefix="bdl", grants={"moderations:create"}, keys_file=Path(os.environ["BOWDLER_API_KEYS_FILE"]))
    metrics = install(app, service="bowdler", registry=REGISTRY)   # request id, trace, access line, HTTP/auth metrics
    auth.enforce(app, prefix="/v1")      # at the end of app setup: fails if a /v1 route has no warden dependency
    metrics.seed_routes(app, prefix="/v1")  # zero-init the per-route series (only when a registry was given)

    @app.post("/v1/moderations")
    def moderate(req: ModerationRequest, who: Annotated[Principal, Depends(auth.require("moderations:create"))]): ...

A missing, malformed or unknown key is 401 `unauthorized`; a known key without the grant is 403 `forbidden`. Both are
raised as HTTPException with that `detail`, so the service's own exception handler shapes the body. The key map is read
at construction and a bad one fails startup. After that the file is checked for changes at most every `reload_interval`
seconds (default 5; 0 turns it off) and a changed file that parses and validates replaces the map atomically; one that
doesn't leaves the previous map in force and is logged on `warden.keys` (see `ServiceAuth`).

An end user's token, forwarded by a calling service, is checked by `auth.require_user(verifier)` (see warden.user): the
route also keeps its `auth.require(grant)`, and the service's key must have `acts_for_users` in its keys file.

The access line (logger `<service>.access`, INFO) carries request_id, trace_id, parent_span_id, consumer, method,
route (the template, never the raw path or query), status, outcome and duration_ms. `consumer` is the authenticated
key's name, or `unknown`. A handler can add `request.state.outcome` (a short bounded word) to it. A request that
carried a verified end-user token also has `user`, the token's `sub`, last; a line without one has no `user` key at
all. Health, readiness and metrics paths are not logged.

With `registry=` (a prometheus_client CollectorRegistry) `install` also records `<service>_http_requests_total`,
`<service>_http_request_duration_seconds` and `<service>_auth_failures_total` (see warden.metrics). They are counted in
the same middleware `finally` as the access line, so a response a handler never got to write (413 from a size limit, 500
from an unhandled exception) is counted too. Without a registry nothing is registered: 0.1.x behaviour.
"""

from __future__ import annotations

import logging
import os
import re
import threading
import time
import uuid
from collections.abc import Awaitable, Callable, Iterable, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, NoReturn, overload

from fastapi import FastAPI, Header, HTTPException, Request
from prometheus_client import CollectorRegistry
from starlette.requests import HTTPConnection
from starlette.responses import Response

from warden import grants as g
from warden import trace
from warden.keys import USER_TOKEN_HEADER, HashMap, Principal, bearer, escape_unsafe
from warden.metrics import DEFAULT_BUCKETS, UNMATCHED, AuthFailure, Metrics
from warden.routes import effective_route_path, flatten_app, in_scope, label

if TYPE_CHECKING:
    from warden.user import User, UserTokenVerifier

log = logging.getLogger("warden.keys")

# No '.' or ':': an id shaped like an IP address would be logged and echoed.
REQUEST_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
UNLOGGED = frozenset({"/healthz", "/readyz", "/livez", "/metrics"})

# Set on every dependency `require` returns, so a test can recognise "some warden guard" without the ServiceAuth that
# made it (assert_routes_guarded in warden.testing). `enforce` still checks against its own instance's set.
GUARD_MARKER = "_warden_guard"
# Set on every dependency `require_user` returns, holding its UserTokenVerifier, so `warden.testing` can find the routes
# that need an end user and the verifier they use. Not a guard: a route also needs `require(grant)` to pass `enforce`.
USER_GUARD_ATTR = "_warden_user_guard"

RELOAD_INTERVAL = 5.0
RELOADED = "reloaded"
FAILED = "failed"
UNREADABLE = "unreadable"
UNAUTHORIZED = "unauthorized"
FORBIDDEN: AuthFailure = "forbidden"
USER_REFUSED: AuthFailure = "user_token"


def _refuse(
    request: HTTPConnection, status: int, detail: str, reason: AuthFailure, *, outcome: str | None = None
) -> NoReturn:
    """Record why on the request (the middleware counts it, the access line reads the outcome), then raise. `detail`
    is what the caller is told (`unauthorized` or `forbidden`: the service's exception handler shapes the body);
    `outcome`, default the same word, is the more specific one for the access line only."""
    request.state.outcome = outcome or detail
    request.state.auth_failure = reason
    raise HTTPException(status_code=status, detail=detail)


def _stamp(path: Path) -> tuple[str, int, int, int, int]:
    """What identifies the file's current content without reading it: the resolved path, device, inode, mtime and size
    of what the path points at. A Kubernetes projected secret updates by swapping a symlink to a new directory, so the
    inode and resolved path change even when mtime and size do not."""
    st = path.stat()  # follows symlinks: the target, not the link
    return (os.path.realpath(path), st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)


class ServiceAuth:
    """Key checks for one service: the key map, the grants the service declares, and the FastAPI dependencies.

    `keys_file` is the hash map the service's ExternalSecret mounts. It is read and validated at construction (a bad
    one raises, so a bad service never starts) and then **reloaded when it changes**: at most every `reload_interval`
    seconds (default 5, 0 disables, negative is an error) a request notices the file's identity (resolved path, inode,
    mtime, size) differs from the one last loaded, reads it, validates it as at startup, and swaps the new map in as one
    assignment under a lock. The check is a `stat` per interval, not per request.

    A file that fails to read, parse or validate **never replaces the working map**. The old one stays in force (nothing
    refused starts to pass, nothing allowed starts to fail), the error is logged on `warden.keys` and counted as
    `failed`, and the same bad content is not retried or re-logged until the file changes again. A file that is valid
    and empty (`[]`) does replace the map, because that is what revoking the last key produces: everyone is then
    refused. What a process cannot reload is the *environment variable* form of a key map, and a mount with `subPath`
    that Kubernetes never updates: those still need a pod roll. `clock` is a monotonic clock, for tests."""

    def __init__(
        self,
        prefix: str,
        grants: Iterable[str],
        keys_file: Path,
        *,
        reload_interval: float = RELOAD_INTERVAL,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if reload_interval < 0:
            raise ValueError("reload_interval must be 0 (off) or a positive number of seconds")
        self.prefix = prefix
        self.declared = frozenset(g.check(x) for x in grants)
        self._file, self._interval, self._clock = keys_file, reload_interval, clock
        self._lock = threading.Lock()
        self._listeners: list[Callable[[str], None]] = []
        self._attempted: object = _stamp(keys_file)  # taken before the read: a change during it is seen next time
        self._unreadable_kind: object = None
        self._keys = HashMap.from_json(prefix, keys_file.read_text(encoding="utf-8"), self.declared)
        self._next_check = clock() + reload_interval
        self._dependencies: set[Callable[..., Principal]] = set()

    @property
    def keys(self) -> HashMap:
        """The key map in force right now. Reload replaces it, never mutates it: hold the ServiceAuth, not this."""
        return self._keys

    def add_reload_listener(self, listener: Callable[[str], None]) -> None:
        """Call `listener("reloaded")` or `listener("failed")` after each reload attempt (`Metrics.watch_keys` does)."""
        self._listeners.append(listener)

    def authenticate(self, token: str) -> Principal | None:
        """The consumer a bearer token belongs to, or None. Notices a changed key file first (interval permitting), so
        every caller, the HTTP dependencies and `warden.mcp` alike, sees a rotated map without a restart."""
        self._maybe_reload()
        return self._keys.principal(token)

    def reload_now(self) -> bool:
        """Check the file immediately, ignoring the interval. True if a new map was swapped in. For tests and for an
        operator hook; requests never need it."""
        with self._lock:
            return self._reload()

    def _maybe_reload(self) -> None:
        if self._interval == 0:
            return
        now = self._clock()
        if now < self._next_check or not self._lock.acquire(blocking=False):  # one checker at a time, others carry on
            return
        try:
            if now >= self._next_check:
                self._next_check = now + self._interval
                self._reload()
        finally:
            self._lock.release()

    def _reload(self) -> bool:
        try:
            stamp: object = _stamp(self._file)
        except OSError as e:
            return self._unreadable(("stat", e.errno), f"cannot stat {self._file}: {e.strerror}")
        if stamp == self._attempted:
            self._unreadable_kind = None  # back to the content already handled
            return False
        try:
            raw = self._file.read_bytes()
        except OSError as e:
            # Not the file's fault, so it is not pinned: the same content must be tried again next interval.
            return self._unreadable(("read", e.errno), f"cannot read {self._file}: {e.strerror}")
        self._unreadable_kind = None
        try:
            keys = HashMap.from_json(self.prefix, raw.decode("utf-8"), self.declared)
        except ValueError as e:
            return self._reject(stamp, f"{self._file} is not a valid key map: {e}")
        self._keys, self._attempted = keys, stamp
        log.info("reloaded the key map from %s", self._file)
        self._notify(RELOADED)
        return True

    def _reject(self, stamp: object, why: str) -> bool:
        """The file's content is bad: pin this version so the same bytes are not retried or re-logged."""
        self._attempted = stamp
        log.error("key map not reloaded, the previous map stays in force: %s", why)
        self._notify(FAILED)
        return False

    def _unreadable(self, kind: object, why: str) -> bool:
        """The file could not be read (or is missing). Nothing is pinned, so the next interval tries again, and the
        outcome is logged and counted once per kind of failure rather than every tick."""
        if kind != self._unreadable_kind:
            self._unreadable_kind = kind
            log.error("key map not reloaded, the previous map stays in force, retrying every interval: %s", why)
            self._notify(UNREADABLE)
        return False

    def _notify(self, result: str) -> None:
        for listener in self._listeners:
            listener(result)

    def _authenticate(self, request: HTTPConnection, authorization: str | None) -> Principal:
        """The calling service from its bearer key, or a 401. Records it on the request for the access line."""
        token = bearer(authorization)
        if token is None:
            _refuse(request, 401, UNAUTHORIZED, "missing")  # no bearer credential was presented
        who = self.authenticate(token)
        if who is None:
            _refuse(request, 401, UNAUTHORIZED, "unknown")
        request.state.principal = who
        return who

    def require(self, grant: str) -> Callable[..., Principal]:
        if grant not in self.declared:
            raise ValueError(f"{grant!r} is not one of this service's declared grants")

        # HTTPConnection, not Request: FastAPI supplies it on websocket routes too.
        def dependency(request: HTTPConnection, authorization: Annotated[str | None, Header()] = None) -> Principal:
            who = self._authenticate(request, authorization)
            if grant not in who.grants:
                _refuse(request, 403, FORBIDDEN, FORBIDDEN)
            return who

        setattr(dependency, GUARD_MARKER, True)
        self._dependencies.add(dependency)
        return dependency

    def require_user(self, verifier: UserTokenVerifier) -> Callable[..., User]:
        """A dependency for a route that acts for an end user: it returns the verified `warden.user.User`.

        Use it next to `require(grant)`, never instead of it: it checks who the caller is and who it acts for, not what
        the caller may do, so a route with only this dependency still fails `enforce`. In order:

        1. The service's key is authenticated as for `require`: missing, malformed or unknown is 401 `unauthorized`.
        2. The key's entry must say `acts_for_users: true`. If it doesn't, the answer is 403 `forbidden`, access-log
           outcome `user_context_not_allowed`, whether or not a user token came with it: a key never granted this
           cannot use it, and is told so rather than silently served as itself.
        3. The user's token is read from the `X-User-Token` header. Missing, repeated or refused by `verifier` is 401
           `unauthorized` with a specific access-log outcome (`user_token_missing`, `user_token_expired`, ...). The
           response body never says which, and the token never reaches a log.
        4. On success `request.state.user` is set, and the access line gains `user` (the token's `sub`).

        The user's identity is whatever the *verified token* says. There is no header the calling service can set to
        name a user, by design (see the threat model in the README)."""
        from warden.user import UserTokenError  # noqa: PLC0415 - the verifier is built, so the extra is installed

        def dependency(
            request: HTTPConnection,
            authorization: Annotated[str | None, Header()] = None,
            x_user_token: Annotated[str | None, Header(alias=USER_TOKEN_HEADER)] = None,  # for OpenAPI; read below
        ) -> User:
            who = self._authenticate(request, authorization)
            if not who.acts_for_users:
                _refuse(request, 403, FORBIDDEN, "user_context", outcome="user_context_not_allowed")
            values = request.headers.getlist(USER_TOKEN_HEADER)  # two headers is ambiguous, so it is no credential
            if not values:
                _refuse(request, 401, UNAUTHORIZED, USER_REFUSED, outcome="user_token_missing")
            if len(values) != 1:
                _refuse(request, 401, UNAUTHORIZED, USER_REFUSED, outcome="user_token_malformed")
            try:
                user = verifier.verify(values[0])
            except UserTokenError as e:
                _refuse(request, 401, UNAUTHORIZED, USER_REFUSED, outcome=e.outcome)
            request.state.user = user
            return user

        setattr(dependency, USER_GUARD_ATTR, verifier)
        return dependency

    def enforce(self, app: FastAPI, prefix: str = "/v1", public: Iterable[str] = ()) -> None:
        """Fail if anything that can answer a request under `prefix` can be reached without a dependency from this
        ServiceAuth (on the endpoint, its router, the include or the app). Every kind of route counts: included routers,
        mounts, frontend routes, plain Starlette routes and websockets, and a route outside the prefix that can still
        match inside it (`/{rest:path}`, a root mount); see `unguarded_routes` for exactly what is seen and how
        `public` is read. A route whose guard is replaced in `dependency_overrides` is a finding too. Call it after
        every route is registered; routes added later are not checked. An entry in `public` that matches nothing is an
        error (a typo would otherwise leave the real route checked under a false belief), and an entry in the app that
        warden can't classify raises `UnknownRouteError`."""
        unguarded = unguarded_routes(app, prefix, public, lambda call: call in self._dependencies)
        if unguarded:
            raise RuntimeError(f"routes under {prefix} without a warden dependency: {', '.join(unguarded)}")


METHOD_ENTRY = re.compile(r"([A-Z]+) (/.*)")


def unguarded_routes(app: FastAPI, prefix: str, public: Iterable[str], is_guard: Callable[[Any], bool]) -> list[str]:
    """One finding per route that can answer a request under `prefix` and is not protected by a dependency satisfying
    `is_guard`, skipping the deliberately open `public` entries. A finding is `METHODS /path`, or `<route> (its guard is
    replaced in dependency_overrides)` when the guard is there but the app overrides it. Raises RuntimeError if a
    `public` entry names no route, and `UnknownRouteError` (a RuntimeError) if the app holds a route entry warden can't
    classify. Shared by `ServiceAuth.enforce` (guard = this instance's dependencies) and
    `warden.testing.assert_routes_guarded` (guard = any warden dependency), so the two cannot disagree.

    Routes come from `warden.routes.flatten_app`: included routers (every prefix and every router-level, include-level
    and app-level dependency applied), mounted apps and frontend routes are all seen. A route is in scope when it can
    match a path under `prefix`, which includes a route outside the prefix such as `/{rest:path}`, `/{ver}/admin` or a
    root mount (see `warden.routes.in_scope`): those are findings too unless guarded or public.

    `public` entries are a route's full path (`/v1/status`: exempts every method of that path), a method and path
    (`GET /v1/status`: exempts only that method, HEAD with GET), or the path of a mount or frontend that holds the route
    (exempts everything inside it). An entry that names nothing is an error."""
    plain, scoped = _parse_public(public)
    leaves = flatten_app(app)
    _check_public(plain, scoped, leaves)
    findings = []
    for leaf in leaves:
        if leaf.has_children or not in_scope(leaf, prefix) or _is_public(leaf, plain, scoped):
            continue
        guards = _guards(leaf.dependant, is_guard) if leaf.dependant is not None else []
        if not guards:
            findings.append(label(leaf))
        elif any(g in leaf.overrides for g in guards):
            findings.append(f"{label(leaf)} (its guard is replaced in dependency_overrides)")
    return findings


def _parse_public(public: Iterable[str]) -> tuple[set[str], set[tuple[str, str]]]:
    plain: set[str] = set()
    scoped: set[tuple[str, str]] = set()
    for entry in public:
        if m := METHOD_ENTRY.fullmatch(entry):
            scoped.add((m[1], m[2]))
        else:
            plain.add(entry)
    return plain, scoped


def _check_public(plain: set[str], scoped: set[tuple[str, str]], leaves: Sequence[Any]) -> None:
    paths = {leaf.path for leaf in leaves}
    stale = sorted(plain - paths)
    stale += sorted(f"{m} {p}" for m, p in scoped if not any(leaf.path == p and m in leaf.methods for leaf in leaves))
    if stale:
        raise RuntimeError(f"public names no route: {', '.join(stale)}")


def _is_public(leaf: Any, plain: set[str], scoped: set[tuple[str, str]]) -> bool:
    if leaf.path in plain or plain.intersection(leaf.mounts):
        return True
    named = {m for m, p in scoped if p == leaf.path}
    needed = leaf.methods - ({"HEAD"} if "GET" in named else set())
    return bool(leaf.methods) and needed <= named


def _guards(dependant: Any, is_guard: Callable[[Any], bool]) -> list[Any]:
    """Every dependency of `dependant`, at any depth, that satisfies `is_guard`."""
    found = []
    for d in dependant.dependencies:
        if is_guard(d.call):
            found.append(d.call)
        found += _guards(d, is_guard)
    return found


def is_warden_guard(call: Any) -> bool:
    return getattr(call, GUARD_MARKER, False) is True


@overload
def install(
    app: FastAPI,
    service: str,
    unlogged: Iterable[str] = UNLOGGED,
    *,
    registry: CollectorRegistry,
    buckets: Sequence[float] = DEFAULT_BUCKETS,
) -> Metrics: ...
@overload
def install(
    app: FastAPI,
    service: str,
    unlogged: Iterable[str] = UNLOGGED,
    registry: None = None,
    buckets: Sequence[float] = ...,
) -> None: ...
def install(
    app: FastAPI,
    service: str,
    unlogged: Iterable[str] = UNLOGGED,
    registry: CollectorRegistry | None = None,
    buckets: Sequence[float] = DEFAULT_BUCKETS,
) -> Metrics | None:
    """Add the request-id, trace-context and access-line middleware, and with `registry` the HTTP and auth metrics.

    `service` names the logger (`<service>.access`) and prefixes the metrics. `unlogged` are exact paths left out of
    the access line and of the request metrics (probes and the scrape itself would otherwise be most of the traffic).
    `registry` is the service's own CollectorRegistry; `None` (the default) registers and records nothing, which is
    exactly 0.1.x. `buckets` are the duration histogram's upper bounds in seconds.

    Returns the `Metrics` handle when a registry was given, else None; call `metrics.seed_routes(app, prefix)` after
    the routes exist to zero-init the per-route series. A second install for the same service on the same registry
    replaces the first's collectors. Raises ValueError if the registry holds a series of the same name that warden did
    not register (the service's own `<service>_auth_failures_total`)."""
    access = logging.getLogger(f"{service}.access")
    quiet = frozenset(unlogged)
    metrics = Metrics(service, registry, buckets) if registry is not None else None

    @app.middleware("http")
    async def context(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        rid = request.headers.get("x-request-id", "")
        rid = rid if REQUEST_ID.fullmatch(rid) else uuid.uuid4().hex
        request.state.request_id = rid
        ctx = trace.parse(request.headers.getlist("traceparent"))
        token = trace.current.set(ctx)
        started = time.perf_counter()
        status = 500  # what an exception that escapes call_next becomes, for the log line and the metrics alike
        try:
            response = await call_next(request)
            status = response.status_code
            response.headers["X-Request-Id"] = rid
            return response
        finally:
            trace.current.reset(token)
            seconds = time.perf_counter() - started
            if request.url.path not in quiet:
                _log_access(access, request, rid, ctx, status=status, seconds=seconds)
                if metrics is not None:
                    metrics.observe(request.method, _route_label(request), status, seconds)
            if metrics is not None and (reason := getattr(request.state, "auth_failure", None)):
                metrics.auth_failure(reason)  # outside `quiet`: a refusal on a probe path is worth seeing

    return metrics


def _route_label(request: Request) -> str:
    """The matched route template, or `unmatched`. Never the raw path: that is whatever the caller typed."""
    return effective_route_path(request.scope) or UNMATCHED


def _log_access(
    access: logging.Logger, request: Request, rid: str, ctx: trace.TraceContext | None, *, status: int, seconds: float
) -> None:
    principal = getattr(request.state, "principal", None)
    fields: dict[str, Any] = {
        "request_id": rid,
        "trace_id": ctx.trace_id if ctx else None,
        "parent_span_id": ctx.parent_id if ctx else None,
        "consumer": principal.name if principal else "unknown",
        "method": request.method,
        # The template, never the raw path: a path can carry anything the caller typed.
        "route": effective_route_path(request.scope),
        "status": status,
        "outcome": getattr(request.state, "outcome", None),
        "duration_ms": round(seconds * 1000, 3),
    }
    if user := getattr(request.state, "user", None):
        fields["user"] = user.sub  # the verified subject, never the token; a line without a user has no such key
    # Every string field, whatever its source, is written with control characters escaped: a value a caller can
    # influence (a subject, a route taken from the scope, a future field) can never start a forged log line.
    access.info("request", extra={k: escape_unsafe(v) if isinstance(v, str) else v for k, v in fields.items()})
