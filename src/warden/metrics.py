"""Prometheus metrics for the generic HTTP layer and auth, prefixed by the service name. Server extra only.

    registry = CollectorRegistry(auto_describe=True)
    metrics = install(app, service="bowdler", registry=registry)   # warden.fastapi
    auth.enforce(app, prefix="/v1")
    metrics.seed_routes(app, prefix="/v1")                          # zero-init, after every route exists

Series (`<service>` is the name passed to install):

* `<service>_http_requests_total{method,route,code}`: every request the middleware sees except the unlogged paths
  (health, readiness, metrics). `route` is the matched route template or the literal `unmatched`, so the label set is
  bounded by the code, never by what a caller types. `code` is the numeric status as a string, 500 when the request
  raised. The counting lives in the middleware, not in handlers, so a 413 from a body-size limit or a 500 from an
  unhandled exception is counted like any other answer.
* `<service>_http_request_duration_seconds{route}`: wall time through the whole stack, same route label and exclusions.
* `<service>_auth_failures_total{reason}`: `missing` (no bearer credential presented), `unknown` (a bearer token no key
  matches), `forbidden` (a known key without the grant). All three exist at 0 from startup. Only HTTP routes are
  counted: the counter is read off the request by the middleware, and a websocket never passes through it.

MCP (`warden.mcp.McpGuard`, `mcp` extra) adds two more series, only when the guard is given the `Metrics` that `install`
returned, so a service without MCP exports exactly the three above:

* `<service>_mcp_requests_total{method,tool,code}`: every JSON-RPC message the guard saw, authenticated or not. `method`
  is the JSON-RPC method (`tools/call`, `tools/list`, `server/discover`, ...) or `other`. `tool` is the registered tool
  name for a `tools/call` that named one, `unknown` for a `tools/call` whose name is not a registered tool (or that was
  refused before the name was looked at), `none` for every other method; never what the caller typed. `code` is the
  HTTP-style status the access line carries: 200, 400 (malformed input), 401 (missing or invalid key), 403 (no grant),
  404 (unknown tool), 500 (the tool raised).
* `<service>_mcp_request_duration_seconds{method,tool}`: wall time of the same messages.

Refusals feed the same `<service>_auth_failures_total{reason}` as HTTP (`missing`, `unknown`, `forbidden`), so one alert
covers both surfaces.

Why zero-init: a Prometheus counter does not exist until its first increment, so `rate()` over a series that has never
fired is empty rather than 0, `increase()` misses the first event after a restart (no previous sample to subtract) and
`absent()` alerts fire on a healthy service. `auth_failures_total` is seeded for its three fixed reasons. The request
counter has an open label space (a 404 route name or a 503 code is not knowable up front), so only what is knowable is
seeded: `seed_routes` creates (method, route, code) for each route under a prefix, for the success codes you name.
Anything else appears on first use, so alert on ratios against the seeded series, never on `absent()` of a rare code.

A second `install` for the same service on the same registry replaces the first one's collectors: tests (and a
service that rebuilds its app) call `create_app` many times against one module-level registry, and the counts that
matter are the live app's. A collector of the same name that warden did not register (a service's own old
`<service>_auth_failures_total`) still raises ValueError.

`_created` timestamps are a process-wide switch in prometheus_client (`disable_created_metrics()`), not per registry;
the service's own metrics module already decides that, and warden leaves it alone.
"""

from __future__ import annotations

import weakref
from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING, Literal, get_args

from prometheus_client import CollectorRegistry, Counter, Histogram

if TYPE_CHECKING:
    from fastapi import FastAPI

    from warden.fastapi import ServiceAuth

AuthFailure = Literal["missing", "unknown", "forbidden", "user_token", "user_context"]
# Seeded at 0 from startup. The two user reasons are not: a service without end-user tokens keeps exactly the three
# series it always had, and one that uses them calls `Metrics.seed_user_reasons()`.
AUTH_FAILURES: tuple[str, ...] = get_args(AuthFailure)[:3]
USER_AUTH_FAILURES: tuple[str, ...] = get_args(AuthFailure)[3:]
RELOAD_RESULTS: tuple[str, ...] = ("reloaded", "failed", "unreadable")

# The literal for a request that matched no route (a 404): one label value, however many paths callers probe.
UNMATCHED = "unmatched"

# 5 ms to 10 s: wide enough for a cache hit through a slow upstream. A service with a tighter SLO passes its own.
DEFAULT_BUCKETS: tuple[float, ...] = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)

# HEAD and OPTIONS are added by Starlette and CORS, and are not what a service author thinks of as its routes.
_SKIP_METHODS = frozenset({"HEAD", "OPTIONS"})

# The method label is bounded here, not by the HTTP parser: httptools passes PURGE, LINK and the rest of llhttp's
# table, and h11 passes anything token-shaped. Everything else is one value.
_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
OTHER_METHOD = "other"


# registry -> service -> the Metrics installed there, so a re-install can take the previous collectors out first.
_installed: weakref.WeakKeyDictionary[CollectorRegistry, dict[str, Metrics]] = weakref.WeakKeyDictionary()


class Metrics:
    """The three warden collectors on one registry. Built by `warden.fastapi.install`; hold the return value to call
    `seed_routes`. A later install for the same service on the same registry unregisters this one. A same-named
    collector warden did not register raises ValueError (prometheus_client's duplicate-name check), which is the right
    failure: a service still defining its own `<service>_auth_failures_total` (delete it when adopting warden 0.2)."""

    def __init__(
        self,
        service: str,
        registry: CollectorRegistry,
        buckets: Sequence[float] = DEFAULT_BUCKETS,
    ) -> None:
        installed = _installed.setdefault(registry, {})
        if service in installed:
            installed.pop(service).unregister()
        self._registry = registry
        self._service = service
        self._reloads: Counter | None = None
        self._watching: weakref.WeakSet[ServiceAuth] = weakref.WeakSet()
        self.requests = Counter(
            f"{service}_http_requests_total",
            "HTTP requests by method, matched route template ('unmatched' for none) and numeric status code.",
            ["method", "route", "code"],
            registry=registry,
        )
        self.duration = Histogram(
            f"{service}_http_request_duration_seconds",
            "Wall time of HTTP requests through the middleware stack, by matched route template.",
            ["route"],
            buckets=tuple(buckets),
            registry=registry,
        )
        self.auth_failures = Counter(
            f"{service}_auth_failures_total",
            "Requests refused by warden auth, by reason: missing credential, unknown key, key without the grant.",
            ["reason"],
            registry=registry,
        )
        for reason in AUTH_FAILURES:
            self.auth_failures.labels(reason).inc(0)
        installed[service] = self

    @property
    def registry(self) -> CollectorRegistry:
        """The registry these collectors live on, so `warden.mcp` can add its series next to them."""
        return self._registry

    def unregister(self) -> None:
        """Take this install's collectors off its registry."""
        for collector in (self.requests, self.duration, self.auth_failures, self._reloads):
            if collector is not None:
                self._registry.unregister(collector)

    def observe(self, method: str, route: str, status: int, seconds: float) -> None:
        self.requests.labels(method if method in _METHODS else OTHER_METHOD, route, str(status)).inc()
        self.duration.labels(route).observe(seconds)

    def auth_failure(self, reason: str) -> None:
        self.auth_failures.labels(reason).inc()

    def seed_user_reasons(self) -> None:
        """Create the end-user refusal reasons (`user_token`, `user_context`) at 0, for a service that uses
        `ServiceAuth.require_user`. Left out of the default so a service without user tokens exports what it always
        did."""
        for reason in USER_AUTH_FAILURES:
            self.auth_failures.labels(reason).inc(0)

    def watch_keys(self, auth: ServiceAuth) -> None:
        """Count the key map's reloads in `<service>_key_reloads_total{result}`, all created at 0: `reloaded`; `failed`
        (a changed file did not parse or validate, the previous map stays in force); `unreadable` (the file could not
        be read or is missing, retried every interval). Only a service that calls this exports the series. Alert on
        `increase(...{result=~"failed|unreadable"}[15m]) > 0`."""
        if self._reloads is None:
            self._reloads = Counter(
                f"{self._service}_key_reloads_total",
                "Reloads of the API key map from its file: reloaded, failed (invalid content) or unreadable.",
                ["result"],
                registry=self._registry,
            )
            for result in RELOAD_RESULTS:
                self._reloads.labels(result).inc(0)
        if auth in self._watching:  # watching twice would count every reload twice
            return
        self._watching.add(auth)
        counter = self._reloads
        auth.add_reload_listener(lambda result: counter.labels(result).inc())

    def seed_routes(self, app: FastAPI, prefix: str = "/v1", codes: Iterable[str] = ("200",)) -> None:
        """Create `(method, route, code)` at 0 for every HTTP route under `prefix`, plus its duration series, so a
        route that has not been called yet already exports 0 rather than nothing. Call it after every route is
        registered (next to `enforce`); routes added later are not seeded. `codes` are the success codes the routes
        return ("200", or "201" for a create). Mounts, websockets and HEAD/OPTIONS have no method here and are skipped.
        The set is bounded by the app's own routes."""
        from warden.routes import flatten_app  # noqa: PLC0415 - needs FastAPI, which `Metrics` itself does not

        wanted = tuple(codes)
        for route in flatten_app(app):  # sees through included routers: a route in one is seeded too
            if route.catch_all or not route.path.startswith(prefix):  # a mount or frontend has no per-route series
                continue
            for method in sorted(route.methods - _SKIP_METHODS):
                for code in wanted:
                    self.requests.labels(method, route.path, code).inc(0)
                self.duration.labels(route.path)


# registry -> service -> the McpMetrics installed there; apart from `_installed` so an HTTP-only install is untouched.
_mcp_installed: weakref.WeakKeyDictionary[CollectorRegistry, dict[str, McpMetrics]] = weakref.WeakKeyDictionary()


class McpMetrics:
    """The MCP request series on one registry (see the module docstring). Built by `warden.mcp.McpGuard`; a later guard
    for the same service on the same registry replaces this one's collectors, as `Metrics` does."""

    def __init__(self, service: str, registry: CollectorRegistry, buckets: Sequence[float] = DEFAULT_BUCKETS) -> None:
        installed = _mcp_installed.setdefault(registry, {})
        if service in installed:
            installed.pop(service).unregister()
        self._registry = registry
        self.requests = Counter(
            f"{service}_mcp_requests_total",
            "MCP messages by JSON-RPC method, registered tool name and HTTP-style status code.",
            ["method", "tool", "code"],
            registry=registry,
        )
        self.duration = Histogram(
            f"{service}_mcp_request_duration_seconds",
            "Wall time of MCP messages through the warden guard and the tool, by method and registered tool name.",
            ["method", "tool"],
            buckets=tuple(buckets),
            registry=registry,
        )
        installed[service] = self

    def unregister(self) -> None:
        """Take this guard's collectors off its registry."""
        for collector in (self.requests, self.duration):
            self._registry.unregister(collector)

    def observe(self, method: str, tool: str, status: int, seconds: float) -> None:
        """`method` and `tool` must already be bounded (warden.mcp does it): this takes them as given."""
        self.requests.labels(method, tool, str(status)).inc()
        self.duration.labels(method, tool).observe(seconds)

    def seed_tools(self, tools: Iterable[str], codes: Iterable[str] = ("200",)) -> None:
        """Create `tools/call` series at 0 for each registered tool (and the duration series), so a tool nobody has
        called yet exports 0 rather than nothing. `McpGuard.seal` calls it. Other codes appear on first use."""
        wanted = tuple(codes)
        for tool in tools:
            for code in wanted:
                self.requests.labels("tools/call", tool, code).inc(0)
            self.duration.labels("tools/call", tool)
