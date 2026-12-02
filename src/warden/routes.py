"""The one place that turns `app.routes` into the routes a client can actually reach. Server extra (needs FastAPI).

Why this exists: from FastAPI 0.16x `app.include_router(router)` no longer copies the router's routes into `app.routes`.
It appends one opaque `_IncludedRouter` entry that has no `path` and no `dependant`, and the real routes (with their
prefixes and the dependencies of every enclosing router and `include_router(dependencies=[...])`) are computed on
demand. A walk that reads `route.path` and `route.dependant` straight off `app.routes` therefore sees nothing inside an
included router: `ServiceAuth.enforce` and `warden.testing.assert_routes_guarded` passed with an unguarded route in it.
Every walk over the routes in warden (the guard checks, the test helpers and `Metrics.seed_routes`) now goes through
`flatten_routes`, so they cannot disagree about what a route is.

**Public API (semver, from 0.5.0).** Exactly three names are public: `flatten_app(app) -> list[FlatRoute]`, `FlatRoute`
(the fields and the one method listed below) and `UnknownRouteError`. A change to them follows semantic versioning: a
field or behaviour documented here is not removed or changed in a patch or minor release. Everything else in this module
(`flatten_routes`, `effective_route_path`, `in_scope`, `label`, `FlatRoute.dependant` and `FlatRoute.overrides`, the
`FRONTEND*` constants and every underscore name) is internal: warden's own modules use it, it is not in `__all__`,
and it can change in any release. To check that routes are guarded, depend on `warden.testing.assert_routes_guarded` or
`ServiceAuth.enforce`, not on `FlatRoute`: they carry the policy (what counts as a guard, `public`, scope) and
`FlatRoute` carries only the facts.

`flatten_app(app)` returns one `FlatRoute` per leaf, with:

* the **full public path**: every `include_router(prefix=)`, every `APIRouter(prefix=)` and every `Mount` joined;
* the **methods** (empty for a websocket or a mount);
* the **effective dependant**: the endpoint's own dependencies plus those of `APIRouter(dependencies=[...])` at every
  level, `include_router(dependencies=[...])` at every level and the app's own `dependencies`, which is what FastAPI
  runs, so `unguarded_routes` asks the same question the request path answers;
* the enclosing **mounts** (`mounts`). A `Mount` whose app can list its routes (a mounted FastAPI or Starlette app) is
  walked with the mount path as prefix, and each route inside is a leaf. A `Mount` whose app cannot list any routes (a
  raw ASGI app, a static-files app, an empty router) is a leaf of its own (`is_mount` true, `has_children` false): it
  can't be inspected, so it counts as unguarded and is listed unless named in `public`.

**How it reads FastAPI.** It uses `fastapi.routing.iter_route_contexts`, the public iterator that expands included
routers into per-route contexts (`RouteContext`: `original_route`, `path`, `methods`, and the effective `dependant` by
attribute delegation). That function exists in the FastAPI releases that keep included routers un-expanded; in earlier
releases `include_router` copies routes into `app.routes` already prefixed and merged, so they are used as they are
(`_PlainRoute`). The private details are isolated in this module: `effective_route_path` (the effective route context
the request path stores in the ASGI scope; falls back to the matched route's own path), `_low_priority` (the router's
low-priority route list, `_iter_low_priority_routes`, which is how FastAPI 0.165 exposes frontend routes) and
`_mounted_app` (the app inside a `Mount`).

**Hidden-route mechanisms the checker knows** (an audit list; anything else fails closed, below):

1. included routers (`include_router`, at any depth, including the same router twice);
2. mounts (`Mount`): a mounted app that lists routes is walked, one that can't is an opaque catch-all leaf;
3. frontend routes (`app.frontend(...)`, `router.frontend(...)`, FastAPI 0.165): they are kept in a separate
   low-priority list that never appears in `app.routes`, they serve files for everything under their path when no
   normal route matched, and they take the dependencies of their router, include and app. Each is an opaque catch-all
   leaf (`Frontend /path`) that is judged by those dependencies, so it needs a guard or a `public` entry;
4. routes outside the prefix that can still match paths inside it: a catch-all (`/{rest:path}`), a templated first
   segment (`/{ver}/admin`), a root mount or a root frontend. They count as in scope (`in_scope`).

**Fails closed.** A route entry that is neither a recognised leaf (`APIRoute`, `starlette.routing.Route`,
`WebSocketRoute`, `APIWebSocketRoute`) nor a recognised container (`Mount`, an included router) raises
`UnknownRouteError`, naming the type, and so does a leaf whose path is not a string. A future FastAPI that adds a route
kind therefore stops `enforce` at startup instead of being skipped. `assert_routes_guarded` turns it into an
`AssertionError`. So does a FastAPI that has `frontend()` but no way to list its frontend routes, and a frontend entry
whose paths can't be read.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import fastapi.routing
from fastapi.routing import APIWebSocketRoute
from starlette.routing import Mount, Route, WebSocketRoute

# The public API (see the module docstring) and nothing else. warden's own modules import the other helpers by name.
__all__ = ["FlatRoute", "UnknownRouteError", "flatten_app"]

# Present in FastAPI releases that keep `include_router` un-expanded; absent in older ones, where `app.routes` is flat.
_iter_route_contexts: Any = getattr(fastapi.routing, "iter_route_contexts", None)

# The ASGI scope key under which FastAPI keeps its own data, and the entry holding the effective route context.
FRONTEND = "Frontend"
FRONTEND_METHODS = frozenset({"GET", "HEAD"})
_SCOPE_KEY = "fastapi"
_CONTEXT_KEY = "effective_route_context"


class UnknownRouteError(RuntimeError):
    """`app.routes` holds an entry warden can't classify. It is never skipped: guard checks stop and name its type."""


@dataclass(frozen=True, slots=True)
class FlatRoute:
    """One reachable route, as `flatten_app` reports it. **Public from 0.5.0** (semver), the fields below and
    `dependency_calls`; nothing else on the class is.

    * `path: str`: the full public path, every include prefix, router prefix and mount joined (`/v1/a/b/x`). A mount is
      its mount path (`/` for the root mount, which Starlette calls `""`); a frontend is its path under its prefix.
    * `methods: frozenset[str]`: the HTTP methods as the route declares them (FastAPI's `@app.get` is `{"GET"}`, a
      plain Starlette `Route` also lists `HEAD`), empty for a websocket or a mount. A frontend is `{"GET", "HEAD"}`.
    * `kind: str`: the route class name (`APIRoute`, `Route`, `WebSocketRoute`, `APIWebSocketRoute`, `Mount`). The
      value `"Frontend"` is a frontend route. Treat any other value as informational; only `"Mount"` and `"Frontend"`
      are promised.
    * `mounts: tuple[str, ...]`: the full paths of the enclosing mounts, outermost first, `()` outside any.
    * `is_mount: bool`: this entry is a `Mount` itself.
    * `has_children: bool`: a mount whose routes are listed, so its own routes are separate entries and the mount entry
      itself is not what answers a request. False for a leaf, and for an opaque mount (a raw ASGI app, static files).
    * `catch_all: bool`: serves its path and everything below it (a mount, a frontend).
    * `dependency_calls()`: the callables of the dependencies FastAPI runs for the route, see its docstring.

    Not covered (the names exist and may change or go in any release): `dependant`, FastAPI's own object for the
    route, and `overrides`, the app's `dependency_overrides`. They are what warden's guard checks read; a downstream
    that wants the same answers should call `assert_routes_guarded` rather than read them."""

    path: str
    methods: frozenset[str]
    kind: str  # the route class name, for the message when there are no methods
    dependant: Any | None
    mounts: tuple[str, ...] = ()  # enclosing mount paths (full), outermost first
    is_mount: bool = False
    has_children: bool = False  # a mount whose routes are listed: its leaves are judged instead of the mount itself
    catch_all: bool = False  # serves its path and everything below it (a mount, a frontend)
    overrides: Mapping[Any, Any] = field(default_factory=dict)  # `dependency_overrides` of the app that runs it

    def dependency_calls(self) -> tuple[Callable[..., Any], ...]:
        """The `Depends(...)` callables FastAPI runs for this route, at every depth and in the order it meets them
        (each once): the endpoint's own, those of every enclosing `APIRouter(dependencies=[...])` and
        `include_router(dependencies=[...])`, the app's `dependencies`, and what those depend on in turn. Empty for a
        mount and for any entry FastAPI gives no dependencies. The endpoint function itself is not in it, and neither
        are `dependency_overrides`: the callables are the declared ones, not their replacements. Header and body
        parameters are not dependencies and do not appear."""
        if self.dependant is None:
            return ()
        found: dict[Callable[..., Any], None] = {}
        _collect_calls(self.dependant, found)
        return tuple(found)


def _collect_calls(dependant: Any, found: dict[Callable[..., Any], None]) -> None:
    for sub in dependant.dependencies:
        if sub.call is not None:
            found.setdefault(sub.call)
        _collect_calls(sub, found)


def label(route: FlatRoute) -> str:
    """`GET /v1/a/x`, or `WebSocketRoute /v1/ws` / `Mount /v1/sub` / `Frontend /v1/ui` when there are no methods."""
    if route.kind == FRONTEND:
        return f"{FRONTEND} {route.path}"
    return f"{','.join(sorted(route.methods)) or route.kind} {route.path}"


def in_scope(route: FlatRoute, prefix: str) -> bool:
    """Can this route answer a request whose path starts with `prefix`? A route is in scope when its path starts with
    the prefix, and also when it can match paths under the prefix without starting with it: a templated path whose
    literal part before the first `{` and the prefix are prefixes of each other (`/{rest:path}`, `/{ver}/admin`), and a
    mount or frontend whose path covers the prefix (`/` and the empty mount cover everything)."""
    path = route.path
    if "{" in path:
        literal = path.split("{", 1)[0]
        return literal.startswith(prefix) or prefix.startswith(literal)
    if route.catch_all:
        base = "" if path == "/" else path.rstrip("/")
        if prefix == base or prefix.startswith(base + "/"):
            return True
    return path.startswith(prefix)


class _PlainRoute:
    """A route from `app.routes` in a FastAPI that does not wrap them: the same attributes as `RouteContext`."""

    def __init__(self, route: Any) -> None:
        self.original_route = route
        self.path = getattr(route, "path", None)
        self.methods = getattr(route, "methods", None)
        self.dependant = getattr(route, "dependant", None)
        self.routes = getattr(route, "routes", None)


def _contexts(routes: Sequence[Any]) -> Iterator[Any]:
    if _iter_route_contexts is not None:
        yield from _iter_route_contexts(routes)
    else:
        yield from (_PlainRoute(r) for r in routes)


def _unknown(route: Any, why: str) -> UnknownRouteError:
    kind = type(route).__qualname__
    return UnknownRouteError(
        f"app.routes holds a {kind} that warden can't classify ({why}), so it can't tell whether it is guarded. "
        "Not skipped on purpose: upgrade warden, or open an issue naming this type."
    )


def flatten_app(app: Any) -> list[FlatRoute]:
    """Every reachable leaf of a FastAPI/Starlette app: `app.routes` (included routers expanded, mounts walked) plus the
    low-priority frontend routes. Raises `UnknownRouteError` for anything it can't classify; never a partial list."""
    return _walk(app.routes, _low_priority(app), _overrides_of(app), "", ())


def flatten_routes(routes: Sequence[Any]) -> list[FlatRoute]:
    """`flatten_app` for a bare route list. It cannot see low-priority (frontend) routes or `dependency_overrides`,
    which belong to the app, so warden's own checks use `flatten_app`."""
    return _walk(routes, [], {}, "", ())


def _overrides_of(app: Any) -> Mapping[Any, Any]:
    found = getattr(app, "dependency_overrides", None)
    return found if isinstance(found, Mapping) else {}


def _low_priority(owner: Any) -> list[Any]:
    """The router's low-priority routes (FastAPI 0.165 keeps `frontend()` routes there, outside `app.routes`).

    Feature-detected: a FastAPI without `frontend()` has none; one that has `frontend()` but not the iterator we read
    it with cannot be inspected, so that is an error, not an empty list."""
    router = getattr(owner, "router", owner)
    iterator = getattr(router, "_iter_low_priority_routes", None)
    if callable(iterator):
        return list(iterator())
    if hasattr(router, "frontend"):
        raise UnknownRouteError(
            f"{type(router).__qualname__} has frontend() but warden can't list its frontend routes, so it can't tell "
            "whether they are guarded. Not skipped on purpose: upgrade warden, or open an issue naming this FastAPI."
        )
    return []


def _mounted_app(mount: Any) -> Any:
    """The app a `Mount` serves (not the middleware wrapped around it)."""
    return getattr(mount, "_base_app", None) or mount.app


def _join(prefix: str, path: str) -> str:
    """How FastAPI joins an include prefix and a frontend path: `/` stands for the prefix itself."""
    if not prefix:
        return path
    return prefix if path == "/" else prefix + path


def _frontends(
    entries: Sequence[Any], prefix: str, mounts: tuple[str, ...], overrides: Mapping[Any, Any]
) -> list[FlatRoute]:
    out = []
    for entry in entries:
        group = getattr(entry, "original_route", entry)
        inner, front = getattr(group, "routes", None), getattr(entry, "frontend_prefix", "")
        found = [getattr(r, "path", None) for r in inner] if isinstance(inner, list) and inner else []
        paths = [p for p in found if isinstance(p, str) and p]
        if not paths or len(paths) != len(found) or not isinstance(front, str):
            raise _unknown(group, "a low-priority route whose paths it can't read")
        dependant = getattr(entry, "dependant", None)
        out += [
            FlatRoute(
                prefix + _join(front, p),
                FRONTEND_METHODS,
                FRONTEND,
                dependant,
                mounts,
                catch_all=True,
                overrides=overrides,
            )
            for p in paths
        ]
    return out


def _walk(
    routes: Sequence[Any],
    low_priority: Sequence[Any],
    overrides: Mapping[Any, Any],
    prefix: str,
    mounts: tuple[str, ...],
) -> list[FlatRoute]:
    out: list[FlatRoute] = []
    for rc in _contexts(routes):
        route = rc.original_route
        path = rc.path
        if not isinstance(path, str):
            raise _unknown(route, "its path is not a string")
        full = prefix + path
        if isinstance(route, Mount):
            out += _mount(rc, full, mounts)
        elif isinstance(route, Route | WebSocketRoute | APIWebSocketRoute):
            methods = frozenset(getattr(rc, "methods", None) or ())
            dependant = getattr(rc, "dependant", None)
            out.append(FlatRoute(full, methods, type(route).__name__, dependant, mounts, overrides=overrides))
        else:
            raise _unknown(route, "neither a route nor a container it recognises")
    return out + _frontends(low_priority, prefix, mounts, overrides)


def _mount(rc: Any, full: str, mounts: tuple[str, ...]) -> list[FlatRoute]:
    inner = getattr(rc, "routes", None)
    listed = list(inner) if isinstance(inner, Sequence) else []
    app = _mounted_app(rc.original_route)
    low = _low_priority(app)
    shown = full or "/"  # the root mount is "" to Starlette; `public` and messages call it "/"
    kind = type(rc.original_route).__name__
    here = FlatRoute(shown, frozenset(), kind, None, mounts, True, bool(listed or low), True)
    return [here, *_walk(listed, low, _overrides_of(app), full, (*mounts, shown))]


def effective_route_path(scope: Mapping[str, Any]) -> str | None:
    """The full path template of the route that matched this request, or None when nothing matched.

    `scope["route"]` is the route as it was declared on its own router, so for a router included under a prefix it holds
    `/x`, not `/v1/a/x`, and the same router included twice would share one label. FastAPI stores the effective route
    (with the prefixes joined) in the scope for the request; this reads it, and falls back to the declared route's path
    when it isn't there (an older FastAPI, a plain route, a mount)."""
    fastapi_scope = scope.get(_SCOPE_KEY)
    context = fastapi_scope.get(_CONTEXT_KEY) if isinstance(fastapi_scope, dict) else None
    path = getattr(context, "path", None)
    if isinstance(path, str) and path:
        return path
    declared = getattr(scope.get("route"), "path", None)
    return declared if isinstance(declared, str) and declared else None
