"""The route guard checks see through included routers and mounts (FastAPI 0.16x keeps `include_router` un-expanded).

Written against the public API only (`ServiceAuth.enforce`, `assert_routes_guarded`, `install`,
`Metrics.seed_routes`), so the same file runs against warden 0.3.0, where most of it fails: a route inside an included
router was never checked there."""

import json
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Annotated, Any

import fastapi.routing
import pytest
from fastapi import APIRouter, Depends, FastAPI, Request, WebSocket
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import BaseRoute, Host, Route
from starlette.staticfiles import StaticFiles

from warden.fastapi import ServiceAuth, install
from warden.keys import Principal, digest
from warden.routes import UnknownRouteError, _frontends, _low_priority
from warden.testing import assert_routes_guarded

# FastAPI that keeps include_router un-expanded (the layout that hid routes). Older ones copy routes at include time and
# drop a mount or a route added to the router afterwards, so those two behaviours only exist on the new layout.
NEW_LAYOUT = hasattr(fastapi.routing, "iter_route_contexts")
KEY = "bdl_" + "A" * 43
GRANT = "moderations:create"


@pytest.fixture
def auth(tmp_path: Path) -> ServiceAuth:
    f = tmp_path / "keys.json"
    f.write_text(json.dumps([{"name": "svc", "sha256": digest(KEY), "grants": "*"}]))
    return ServiceAuth("bdl", {GRANT}, f)


def ok() -> dict[str, str]:
    return {}


def both_fail(app: FastAPI, auth: ServiceAuth, match: str, prefix: str = "/v1", **kw: Any) -> None:
    """The route is reported by `enforce` and by `assert_routes_guarded`, with the same text."""
    with pytest.raises(RuntimeError, match=match):
        auth.enforce(app, prefix, **kw)
    with pytest.raises(AssertionError, match=match):
        assert_routes_guarded(app, prefix, **kw)


def both_pass(app: FastAPI, auth: ServiceAuth, prefix: str = "/v1", **kw: Any) -> None:
    auth.enforce(app, prefix, **kw)
    assert_routes_guarded(app, prefix, **kw)


# ---- the bug: a route inside an included router -------------------------------------------------------------------


def test_an_unguarded_route_inside_an_included_router_is_caught(auth: ServiceAuth) -> None:
    app, router = FastAPI(), APIRouter(prefix="/v1")
    router.get("/open")(ok)
    app.include_router(router)
    both_fail(app, auth, r"GET /v1/open")


def test_an_unguarded_route_in_a_router_included_with_a_prefix_is_caught(auth: ServiceAuth) -> None:
    app, router = FastAPI(), APIRouter()
    router.get("/open")(ok)
    app.include_router(router, prefix="/v1")
    both_fail(app, auth, r"GET /v1/open")


def test_a_guard_supplied_by_include_router_dependencies_passes(auth: ServiceAuth) -> None:
    app, router = FastAPI(), APIRouter()
    router.get("/x")(ok)  # no guard on the endpoint or the router: only the include supplies it
    app.include_router(router, prefix="/v1", dependencies=[Depends(auth.require(GRANT))])
    both_pass(app, auth)


def test_a_guard_supplied_by_the_routers_own_dependencies_passes(auth: ServiceAuth) -> None:
    app = FastAPI()
    router = APIRouter(prefix="/v1", dependencies=[Depends(auth.require(GRANT))])
    router.get("/x")(ok)
    app.include_router(router)
    both_pass(app, auth)


def test_a_guard_on_the_endpoint_itself_still_passes_inside_an_included_router(auth: ServiceAuth) -> None:
    app, router = FastAPI(), APIRouter(prefix="/v1")

    @router.get("/x")
    def x(who: Annotated[Principal, Depends(auth.require(GRANT))]) -> dict[str, str]:
        return {}

    app.include_router(router)
    both_pass(app, auth)


def test_a_guard_supplied_by_the_app_dependencies_passes(auth: ServiceAuth) -> None:
    app = FastAPI(dependencies=[Depends(auth.require(GRANT))])
    router = APIRouter(prefix="/v1")
    router.get("/x")(ok)
    app.include_router(router)
    both_pass(app, auth)


def test_three_levels_of_nesting_report_the_full_public_path(auth: ServiceAuth) -> None:
    inner, middle, outer, app = APIRouter(prefix="/b"), APIRouter(prefix="/a"), APIRouter(), FastAPI()
    inner.get("/x")(ok)
    middle.include_router(inner)
    outer.include_router(middle)
    app.include_router(outer, prefix="/v1")
    both_fail(app, auth, r"routes under /v1 without a warden dependency: GET /v1/a/b/x$")


def test_a_guard_at_any_level_of_the_nesting_covers_the_route(auth: ServiceAuth) -> None:
    for level in ("inner", "middle", "include"):
        app = FastAPI()
        guard = [Depends(auth.require(GRANT))]
        inner = APIRouter(prefix="/b", dependencies=guard if level == "inner" else [])
        middle = APIRouter(prefix="/a", dependencies=guard if level == "middle" else [])
        inner.get("/x")(ok)
        middle.include_router(inner)
        app.include_router(middle, prefix="/v1", dependencies=guard if level == "include" else [])
        both_pass(app, auth)


def test_a_guard_on_a_sibling_does_not_cover_the_unguarded_route_and_only_that_one_is_reported(
    auth: ServiceAuth,
) -> None:
    app = FastAPI()
    guarded = APIRouter(prefix="/g", dependencies=[Depends(auth.require(GRANT))])
    open_ = APIRouter(prefix="/o")
    guarded.get("/x")(ok)
    open_.get("/y")(ok)
    app.include_router(guarded, prefix="/v1")
    app.include_router(open_, prefix="/v1")
    with pytest.raises(RuntimeError) as e:
        auth.enforce(app)
    assert str(e.value).endswith("GET /v1/o/y")
    with pytest.raises(AssertionError) as a:
        assert_routes_guarded(app)
    assert str(a.value).endswith("GET /v1/o/y")


def test_public_names_a_path_inside_an_included_router(auth: ServiceAuth) -> None:
    app, router = FastAPI(), APIRouter(prefix="/v1/status")
    router.get("/live")(ok)
    app.include_router(router)
    both_fail(app, auth, r"GET /v1/status/live")
    both_pass(app, auth, public=["/v1/status/live"])


def test_a_public_entry_that_names_no_route_still_raises_with_included_routers(auth: ServiceAuth) -> None:
    app, router = FastAPI(), APIRouter(prefix="/v1", dependencies=[Depends(auth.require(GRANT))])
    router.get("/x")(ok)
    app.include_router(router)
    both_fail(app, auth, r"public names no route: /v1/typo", public=["/v1/typo"])
    both_fail(app, auth, r"public names no route: /x", public=["/x"])  # the router-relative path is not a public path


def test_the_same_router_included_twice_is_checked_under_both_prefixes(auth: ServiceAuth) -> None:
    app, router = FastAPI(), APIRouter()
    router.get("/x")(ok)
    app.include_router(router, prefix="/v1")
    app.include_router(router, prefix="/v2", dependencies=[Depends(auth.require(GRANT))])  # only the second is guarded
    both_fail(app, auth, r"GET /v1/x$", prefix="/v")
    both_pass(app, auth, prefix="/v2")


def test_the_same_router_included_twice_reports_both_when_neither_is_guarded(auth: ServiceAuth) -> None:
    app, router = FastAPI(), APIRouter()
    router.get("/x")(ok)
    app.include_router(router, prefix="/v1")
    app.include_router(router, prefix="/v2")
    both_fail(app, auth, r"GET /v1/x, GET /v2/x$", prefix="/v")


@pytest.mark.skipif(not NEW_LAYOUT, reason="older FastAPI copies routes at include time")
def test_a_guarded_route_added_to_the_router_after_it_was_included_is_seen(auth: ServiceAuth) -> None:
    app, router = FastAPI(), APIRouter(prefix="/v1")
    app.include_router(router)
    router.get("/late")(ok)  # FastAPI computes included routes on demand, and so must the check
    both_fail(app, auth, r"GET /v1/late")


def test_a_websocket_in_an_included_router_is_checked(auth: ServiceAuth) -> None:
    app, router = FastAPI(), APIRouter(prefix="/v1")

    @router.websocket("/ws")
    async def ws(websocket: WebSocket) -> None:
        await websocket.accept()

    app.include_router(router)
    both_fail(app, auth, r"/v1/ws")
    guarded = FastAPI()
    guarded.include_router(router, dependencies=[Depends(auth.require(GRANT))])
    both_pass(guarded, auth)


def test_a_plain_starlette_route_in_an_included_router_is_checked(auth: ServiceAuth) -> None:
    app, router = FastAPI(), APIRouter()

    async def raw(_: Request) -> PlainTextResponse:
        return PlainTextResponse("x")

    router.add_route(
        "/raw", raw
    )  # served at /v1/raw: add_route ignores the router's own prefix, include_router's applies
    app.include_router(router, prefix="/v1")
    assert TestClient(app).get("/v1/raw").status_code == 200
    both_fail(app, auth, r"GET,HEAD /v1/raw|HEAD,GET /v1/raw")


# ---- mounts --------------------------------------------------------------------------------------------------------


def sub_app(auth: ServiceAuth, guarded: bool) -> FastAPI:
    sub = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    if guarded:
        sub.get("/x")(ok)
        sub.router.dependencies.append(Depends(auth.require(GRANT)))
        sub.router.routes.clear()
        sub.get("/x")(ok)  # re-added after the router-level guard, so it is baked in
    else:
        sub.get("/x")(ok)
    return sub


def test_a_mounted_app_is_walked_and_its_unguarded_route_is_reported_with_the_mount_prefix(auth: ServiceAuth) -> None:
    app = FastAPI()
    app.mount("/v1/sub", sub_app(auth, guarded=False))
    both_fail(app, auth, r"GET /v1/sub/x$")


def test_a_mounted_app_whose_routes_are_all_guarded_passes_without_public(auth: ServiceAuth) -> None:
    app = FastAPI()
    app.mount("/v1/sub", sub_app(auth, guarded=True))
    both_pass(app, auth)


def test_public_may_name_the_mount_to_exempt_everything_inside_it(auth: ServiceAuth) -> None:
    app = FastAPI()
    app.mount("/v1/sub", sub_app(auth, guarded=False))
    both_pass(app, auth, public=["/v1/sub"])


def test_a_mount_that_cannot_be_inspected_is_listed_as_unguarded(auth: ServiceAuth) -> None:
    async def asgi(scope: Any, receive: Any, send: Any) -> None:
        return None

    app = FastAPI()
    app.mount("/v1/raw", asgi)
    both_fail(app, auth, r"Mount /v1/raw")
    both_pass(app, auth, public=["/v1/raw"])


@pytest.mark.skipif(not NEW_LAYOUT, reason="older FastAPI drops a mount on an included router")
def test_a_mount_inside_an_included_router_is_found_under_the_path_it_is_served_at(auth: ServiceAuth) -> None:
    # Starlette's mount ignores the router's own prefix (only include_router's applies): the served path is /v1/sub/x.
    app, router = FastAPI(), APIRouter(prefix="/m")
    router.mount("/sub", sub_app(auth, guarded=False))
    app.include_router(router, prefix="/v1")
    assert TestClient(app).get("/v1/sub/x").status_code == 200
    both_fail(app, auth, r"GET /v1/sub/x$")


def test_nested_mounts_join_their_prefixes(auth: ServiceAuth) -> None:
    inner = sub_app(auth, guarded=False)
    outer = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    outer.mount("/b", inner)
    app = FastAPI()
    app.mount("/v1/a", outer)
    both_fail(app, auth, r"GET /v1/a/b/x$")


def test_an_included_router_inside_a_mounted_app_is_seen(auth: ServiceAuth) -> None:
    sub, router = FastAPI(docs_url=None, redoc_url=None, openapi_url=None), APIRouter(prefix="/r")
    router.get("/open")(ok)
    sub.include_router(router)
    app = FastAPI()
    app.mount("/v1/sub", sub)
    both_fail(app, auth, r"GET /v1/sub/r/open$")


# ---- fail closed ---------------------------------------------------------------------------------------------------


class Weird(BaseRoute):
    """A route kind warden has never heard of, standing in for whatever a future FastAPI adds."""

    path = "/v1/weird"


class NoPath(BaseRoute):
    pass


@pytest.mark.parametrize("entry", [Weird(), NoPath()])
def test_an_unknown_route_type_fails_closed_naming_it(auth: ServiceAuth, entry: BaseRoute) -> None:
    app = FastAPI()
    app.router.routes.append(entry)
    name = type(entry).__name__
    with pytest.raises(RuntimeError, match=rf"{name} that warden can't classify"):
        auth.enforce(app)
    with pytest.raises(AssertionError, match=rf"{name} that warden can't classify"):
        assert_routes_guarded(app)


def test_an_unknown_entry_outside_the_prefix_still_fails_closed(auth: ServiceAuth) -> None:
    app, router = FastAPI(), APIRouter(prefix="/v1", dependencies=[Depends(auth.require(GRANT))])
    router.get("/x")(ok)
    app.include_router(router)
    app.router.routes.append(NoPath())  # not under /v1, but we can't tell, so we don't guess
    with pytest.raises(RuntimeError, match="NoPath"):
        auth.enforce(app)


def test_an_unknown_entry_inside_a_mounted_app_fails_closed(auth: ServiceAuth) -> None:
    sub = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    sub.router.routes.append(NoPath())
    app = FastAPI()
    app.mount("/v1/sub", sub)
    with pytest.raises(RuntimeError, match="NoPath"):
        auth.enforce(app)


# ---- end to end -----------------------------------------------------------------------------------------------------


def build(auth: ServiceAuth, registry: CollectorRegistry | None = None, unguarded: bool = False) -> FastAPI:
    app = FastAPI()
    install(app, "svc", registry=registry) if registry else install(app, "svc")
    items = APIRouter(prefix="/items", dependencies=[Depends(auth.require(GRANT))])
    items.get("/{item_id}")(ok)
    if unguarded:
        items_open = APIRouter(prefix="/open")
        items_open.get("/leak")(ok)
        app.include_router(items_open, prefix="/v1")
    app.include_router(items, prefix="/v1")
    return app


def test_end_to_end_a_guarded_included_route_needs_a_key(auth: ServiceAuth) -> None:
    app = build(auth)
    auth.enforce(app)
    c = TestClient(app)
    assert c.get("/v1/items/7").status_code == 401
    assert c.get("/v1/items/7", headers={"Authorization": f"Bearer {KEY}"}).status_code == 200


def test_end_to_end_the_unguarded_route_is_caught_at_enforce_time_and_really_is_open(auth: ServiceAuth) -> None:
    app = build(auth, unguarded=True)
    assert TestClient(app).get("/v1/open/leak").status_code == 200  # no key at all: what the check exists to prevent
    with pytest.raises(RuntimeError, match=r"GET /v1/open/leak"):
        auth.enforce(app)


# ---- metrics and the access line use the full path ------------------------------------------------------------------


def series(registry: CollectorRegistry, name: str) -> dict[tuple[str, ...], float]:
    return {tuple(s.labels.values()): s.value for fam in registry.collect() for s in fam.samples if s.name == name}


def test_seed_routes_seeds_a_route_inside_an_included_router(auth: ServiceAuth) -> None:
    registry = CollectorRegistry(auto_describe=True)
    app = build(auth, registry)
    metrics = install(app, "svc", registry=registry)
    metrics.seed_routes(app, prefix="/v1")
    counts = series(registry, "svc_http_requests_total")
    assert counts[("GET", "/v1/items/{item_id}", "200")] == 0
    assert ("/v1/items/{item_id}",) in series(registry, "svc_http_request_duration_seconds_count")


def test_a_request_lands_on_the_seeded_series_not_on_a_router_relative_one(auth: ServiceAuth) -> None:
    registry = CollectorRegistry(auto_describe=True)
    app = build(auth, registry)
    metrics = install(app, "svc", registry=registry)
    metrics.seed_routes(app, prefix="/v1")
    TestClient(app).get("/v1/items/7", headers={"Authorization": f"Bearer {KEY}"})
    counts = series(registry, "svc_http_requests_total")
    assert counts[("GET", "/v1/items/{item_id}", "200")] == 1
    assert [k for k in counts if k[1] == "/items/{item_id}"] == []


def test_the_same_router_included_twice_gets_two_labels_and_two_access_lines(
    auth: ServiceAuth, caplog: pytest.LogCaptureFixture
) -> None:
    registry = CollectorRegistry(auto_describe=True)
    app, router = FastAPI(), APIRouter()
    metrics = install(app, "svc", registry=registry)
    router.get("/x")(ok)
    guard = [Depends(auth.require(GRANT))]
    app.include_router(router, prefix="/v1", dependencies=guard)
    app.include_router(router, prefix="/v2", dependencies=guard)
    metrics.seed_routes(app, prefix="/v")
    c, h = TestClient(app), {"Authorization": f"Bearer {KEY}"}
    with caplog.at_level(logging.INFO):
        c.get("/v1/x", headers=h)
        c.get("/v2/x", headers=h)
        c.get("/v2/x", headers=h)
    counts = series(registry, "svc_http_requests_total")
    assert (counts[("GET", "/v1/x", "200")], counts[("GET", "/v2/x", "200")]) == (1, 2)
    assert [r.route for r in caplog.records if r.name == "svc.access"] == ["/v1/x", "/v2/x", "/v2/x"]  # type: ignore[attr-defined]


def test_an_unmatched_path_is_still_unmatched(auth: ServiceAuth) -> None:
    registry = CollectorRegistry(auto_describe=True)
    app = build(auth, registry)
    TestClient(app).get("/wp-admin/x.php")
    assert ("GET", "unmatched", "404") in series(registry, "svc_http_requests_total")


def test_a_host_route_fails_closed(auth: ServiceAuth) -> None:
    app = FastAPI()
    app.router.routes.append(Host("example.test", app=FastAPI()))
    with pytest.raises(RuntimeError, match="Host that warden can't classify"):
        auth.enforce(app)


# ---- review round: frontend, routes outside the prefix, overrides, per-method public --------------------------------

HAS_FRONTEND = hasattr(APIRouter, "frontend")
needs_frontend = pytest.mark.skipif(not HAS_FRONTEND, reason="this FastAPI has no frontend(): nothing to check")


@pytest.fixture
def dist(tmp_path: Path) -> Path:
    d = tmp_path / "dist"
    d.mkdir()
    (d / "index.html").write_text("<html>")
    (d / "secret.json").write_text('{"s": 1}')
    return d


def served(app: FastAPI, path: str, key: str | None = None, method: str = "GET") -> int:
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    return TestClient(app, raise_server_exceptions=False).request(method, path, headers=headers).status_code


@needs_frontend
def test_a_frontend_route_is_found_and_really_serves_without_a_key(auth: ServiceAuth, dist: Path) -> None:
    app = FastAPI()
    app.get("/v1/a", dependencies=[Depends(auth.require(GRANT))])(ok)
    app.frontend("/v1/ui", directory=dist, check_dir=True)
    assert served(app, "/v1/ui/secret.json") == 200  # the exposure the check exists to catch
    both_fail(app, auth, r"Frontend /v1/ui$")


@needs_frontend
def test_a_frontend_route_in_an_included_router_is_found(auth: ServiceAuth, dist: Path) -> None:
    app, router = FastAPI(), APIRouter()
    router.frontend("/ui", directory=dist, check_dir=True)
    app.include_router(router, prefix="/v1")
    assert served(app, "/v1/ui/secret.json") == 200
    both_fail(app, auth, r"Frontend /v1/ui$")


@needs_frontend
def test_a_frontend_route_in_a_nested_included_router_reports_the_full_path(auth: ServiceAuth, dist: Path) -> None:
    inner, outer, app = APIRouter(prefix="/b"), APIRouter(prefix="/a"), FastAPI()
    inner.frontend("/ui", directory=dist, check_dir=True)
    outer.include_router(inner)
    app.include_router(outer, prefix="/v1")
    assert served(app, "/v1/a/b/ui/secret.json") == 200
    both_fail(app, auth, r"Frontend /v1/a/b/ui$")


@needs_frontend
def test_a_frontend_route_guarded_by_its_router_or_include_passes_and_really_needs_a_key(
    auth: ServiceAuth, dist: Path
) -> None:
    by_router = FastAPI()
    guarded = APIRouter(dependencies=[Depends(auth.require(GRANT))])
    guarded.frontend("/ui", directory=dist, check_dir=True)
    by_router.include_router(guarded, prefix="/v1")
    assert served(by_router, "/v1/ui/secret.json") == 401
    assert served(by_router, "/v1/ui/secret.json", KEY) == 200
    both_pass(by_router, auth)
    by_include, plain = FastAPI(), APIRouter()
    plain.frontend("/ui", directory=dist, check_dir=True)
    by_include.include_router(plain, prefix="/v1", dependencies=[Depends(auth.require(GRANT))])
    assert served(by_include, "/v1/ui/secret.json") == 401
    both_pass(by_include, auth)


@needs_frontend
def test_a_frontend_route_can_be_public_by_its_path(auth: ServiceAuth, dist: Path) -> None:
    app = FastAPI()
    app.frontend("/v1/ui", directory=dist, check_dir=True)
    both_pass(app, auth, public=["/v1/ui"])
    both_fail(app, auth, r"public names no route: /v1/nothing", public=["/v1/nothing"])


@needs_frontend
def test_a_root_frontend_catches_everything_so_it_is_in_scope(auth: ServiceAuth, dist: Path) -> None:
    app = FastAPI()
    app.get("/v1/a", dependencies=[Depends(auth.require(GRANT))])(ok)
    (dist / "v1").mkdir()
    (dist / "v1" / "secret.json").write_text("{}")
    app.frontend("/", directory=dist, check_dir=True)
    assert served(app, "/v1/secret.json") == 200
    both_fail(app, auth, r"Frontend /$")
    both_pass(app, auth, public=["/"])


@needs_frontend
def test_a_mounted_app_with_a_frontend_is_walked(auth: ServiceAuth, dist: Path) -> None:
    sub = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    sub.frontend("/ui", directory=dist, check_dir=True)
    app = FastAPI()
    app.mount("/v1/sub", sub)
    both_fail(app, auth, r"Frontend /v1/sub/ui$")


def test_without_frontend_support_there_are_no_low_priority_routes() -> None:
    """The absence path, on any FastAPI: an app with no `frontend()` and no iterator has nothing to list, an app that
    has `frontend()` but no way to list its routes cannot be inspected and fails closed."""

    class Old:
        pass

    class Blind:
        def frontend(self) -> None: ...

    old, blind = Old(), Blind()
    assert _low_priority(old) == []
    with pytest.raises(UnknownRouteError, match="can't list its frontend routes"):
        _low_priority(blind)


def test_a_frontend_entry_whose_paths_cannot_be_read_fails_closed() -> None:
    group = SimpleNamespace(routes=[SimpleNamespace(path=None)])
    with pytest.raises(UnknownRouteError, match="can't read"):
        _frontends([group], "", (), {})
    empty = [SimpleNamespace(routes=[])]
    with pytest.raises(UnknownRouteError, match="can't read"):
        _frontends(empty, "", (), {})


# -- routes outside the prefix that can still match inside it ---------------------------------------------------------


def test_a_catch_all_outside_the_prefix_is_in_scope(auth: ServiceAuth) -> None:
    app = FastAPI()
    app.get("/v1/a", dependencies=[Depends(auth.require(GRANT))])(ok)
    app.get("/{rest:path}")(ok)
    assert served(app, "/v1/admin") == 200
    both_fail(app, auth, r"GET /\{rest:path\}")


def test_a_templated_first_segment_is_in_scope(auth: ServiceAuth) -> None:
    app = FastAPI()
    app.get("/v1/a", dependencies=[Depends(auth.require(GRANT))])(ok)
    app.get("/{ver}/admin")(ok)
    assert served(app, "/v1/admin") == 200
    both_fail(app, auth, r"GET /\{ver\}/admin")


def test_a_route_whose_literal_start_overlaps_the_prefix_is_in_scope(auth: ServiceAuth) -> None:
    app = FastAPI()
    app.get("/v{n}/admin")(ok)
    assert served(app, "/v1/admin") == 200
    both_fail(app, auth, r"GET /v\{n\}/admin", prefix="/v1")


def test_an_opaque_root_mount_is_in_scope_and_public_names_it_as_slash(auth: ServiceAuth, tmp_path: Path) -> None:
    (tmp_path / "v1").mkdir()
    (tmp_path / "v1" / "a.txt").write_text("secret")
    app = FastAPI()
    app.get("/v1/g", dependencies=[Depends(auth.require(GRANT))])(ok)
    app.mount("/", StaticFiles(directory=tmp_path))
    assert served(app, "/v1/a.txt") == 200
    both_fail(app, auth, r"Mount /$")
    both_pass(app, auth, public=["/"])


def test_a_mount_at_the_empty_path_with_listed_routes_is_judged_by_those_routes(auth: ServiceAuth) -> None:
    inner = Starlette(routes=[Route("/v1/q", lambda r: PlainTextResponse("hi"))])
    app = FastAPI()
    app.mount("", inner)
    assert served(app, "/v1/q") == 200
    both_fail(app, auth, r"GET,HEAD /v1/q|HEAD,GET /v1/q")


def test_routes_that_cannot_match_the_prefix_are_not_in_scope(auth: ServiceAuth) -> None:
    app = FastAPI()
    app.get("/")(ok)  # the home page: matches "/" only
    app.get("/health")(ok)
    app.get("/items/{item_id}")(ok)
    app.get("/v2/{x}")(ok)
    app.get("/v1/a", dependencies=[Depends(auth.require(GRANT))])(ok)
    both_pass(app, auth)


def test_a_mount_that_does_not_cover_the_prefix_is_not_in_scope(auth: ServiceAuth) -> None:
    app = FastAPI()
    app.get("/v1/a", dependencies=[Depends(auth.require(GRANT))])(ok)
    app.mount("/static", FastAPI(docs_url=None, redoc_url=None, openapi_url=None).router)  # not under /v1
    both_pass(app, auth)


# -- dependency_overrides -------------------------------------------------------------------------------------------


def test_a_guard_replaced_in_dependency_overrides_is_a_finding_not_a_pass(auth: ServiceAuth) -> None:
    guard = auth.require(GRANT)
    app = FastAPI()
    app.get("/v1/o", dependencies=[Depends(guard)])(ok)
    app.dependency_overrides[guard] = lambda: None
    assert served(app, "/v1/o") == 200  # no key: the override replaced the check
    both_fail(app, auth, r"GET /v1/o \(its guard is replaced in dependency_overrides\)")


def test_an_override_of_something_else_is_not_a_finding(auth: ServiceAuth) -> None:
    app = FastAPI()
    app.get("/v1/o", dependencies=[Depends(auth.require(GRANT))])(ok)
    app.dependency_overrides[ok] = lambda: {}
    both_pass(app, auth)


def test_an_override_in_a_mounted_apps_own_overrides_is_seen(auth: ServiceAuth) -> None:
    guard = auth.require(GRANT)
    sub = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, dependencies=[Depends(guard)])
    sub.get("/x")(ok)
    sub.dependency_overrides[guard] = lambda: None
    app = FastAPI()
    app.mount("/v1/sub", sub)
    assert served(app, "/v1/sub/x") == 200
    both_fail(app, auth, r"GET /v1/sub/x \(its guard is replaced")


# -- per-method public -----------------------------------------------------------------------------------------------


def test_a_plain_public_path_exempts_every_method(auth: ServiceAuth) -> None:
    app = FastAPI()
    app.get("/v1/p")(ok)
    app.post("/v1/p")(ok)
    both_pass(app, auth, public=["/v1/p"])


def test_a_method_scoped_public_entry_exempts_only_that_method(auth: ServiceAuth) -> None:
    app = FastAPI()
    app.get("/v1/p")(ok)
    app.post("/v1/p")(ok)
    both_fail(app, auth, r"routes under /v1 without a warden dependency: POST /v1/p$", public=["GET /v1/p"])
    both_pass(app, auth, public=["GET /v1/p", "POST /v1/p"])


def test_a_method_scoped_entry_names_a_real_method_or_it_is_stale(auth: ServiceAuth) -> None:
    app = FastAPI()
    app.get("/v1/p")(ok)
    both_fail(app, auth, r"public names no route: DELETE /v1/p", public=["DELETE /v1/p"])
    both_fail(app, auth, r"public names no route: GET /v1/nothing", public=["GET /v1/nothing"])


def test_get_also_covers_head_on_a_starlette_route(auth: ServiceAuth) -> None:
    async def raw(_: Request) -> PlainTextResponse:
        return PlainTextResponse("x")

    app = FastAPI()
    app.add_route("/v1/raw", raw)
    both_pass(app, auth, public=["GET /v1/raw"])


def test_a_route_with_two_methods_needs_both_named(auth: ServiceAuth) -> None:
    app = FastAPI()
    app.api_route("/v1/p", methods=["GET", "POST"])(ok)
    both_fail(app, auth, r"GET,POST /v1/p", public=["GET /v1/p"])
    both_pass(app, auth, public=["GET /v1/p", "POST /v1/p"])


# -- mutants that survived: a guard reachable only as a sub-dependency -------------------------------------------------


def test_a_guard_reachable_only_as_a_sub_dependency_counts(auth: ServiceAuth) -> None:
    guard = auth.require(GRANT)

    def wrapper(who: Annotated[Principal, Depends(guard)]) -> Principal:
        return who

    def outer(w: Annotated[Principal, Depends(wrapper)]) -> Principal:
        return w

    app = FastAPI()
    app.get("/v1/s", dependencies=[Depends(outer)])(ok)
    both_pass(app, auth)
    assert served(app, "/v1/s") == 401


def test_a_decoy_sub_dependency_that_is_not_a_guard_does_not_count(auth: ServiceAuth) -> None:
    def decoy() -> None:
        return None

    def wrapper(d: Annotated[None, Depends(decoy)]) -> None:
        return None

    app = FastAPI()
    app.get("/v1/s", dependencies=[Depends(wrapper)])(ok)
    assert served(app, "/v1/s") == 200
    both_fail(app, auth, r"GET /v1/s$")


def test_another_service_auths_guard_does_not_satisfy_enforce_but_does_satisfy_the_test_helper(
    auth: ServiceAuth, tmp_path: Path
) -> None:
    other = ServiceAuth("bdl", {GRANT}, tmp_path / "keys.json")
    app = FastAPI()
    app.get("/v1/s", dependencies=[Depends(other.require(GRANT))])(ok)
    with pytest.raises(RuntimeError, match="GET /v1/s"):
        auth.enforce(app)
    assert_routes_guarded(app)
