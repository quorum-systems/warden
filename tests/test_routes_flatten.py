"""warden.routes: the flattening helper itself (new in 0.4.0, so these do not run against older warden)."""

import pytest
from fastapi import APIRouter, Depends, FastAPI
from starlette.routing import BaseRoute

from warden import routes
from warden.routes import FlatRoute, UnknownRouteError, effective_route_path, flatten_routes, label


def dep() -> None:
    return None


def calls(route: FlatRoute) -> list[object]:
    return [d.call for d in route.dependant.dependencies] if route.dependant else []


def ok() -> dict[str, str]:
    return {}


def test_flat_routes_carry_the_full_path_methods_and_effective_dependencies() -> None:
    inner = APIRouter(prefix="/b", dependencies=[Depends(dep)])
    inner.get("/x")(ok)
    inner.post("/x")(ok)
    outer = APIRouter(prefix="/a")
    outer.include_router(inner)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.include_router(outer, prefix="/v1")
    flat = flatten_routes(app.routes)
    assert [(r.path, sorted(r.methods)) for r in flat] == [("/v1/a/b/x", ["GET"]), ("/v1/a/b/x", ["POST"])]
    assert all(dep in calls(r) for r in flat)


def test_labels() -> None:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.get("/x")(ok)
    app.mount("/m", FastAPI(docs_url=None, redoc_url=None, openapi_url=None))
    labels = [label(r) for r in flatten_routes(app.routes)]
    assert labels == ["GET /x", "Mount /m"]


def test_an_empty_mount_is_opaque_and_a_listed_one_is_not() -> None:
    sub = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    sub.get("/y")(ok)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/listed", sub)
    app.mount("/empty", FastAPI(docs_url=None, redoc_url=None, openapi_url=None))
    by_path = {r.path: r for r in flatten_routes(app.routes)}
    assert by_path["/listed"].has_children is True
    assert by_path["/listed/y"].mounts == ("/listed",)
    assert by_path["/empty"].has_children is False
    assert by_path["/empty"].is_mount is True


def test_unknown_types_raise_and_name_the_type() -> None:
    class Strange(BaseRoute):
        path = "/s"

    app = FastAPI()
    app.router.routes.append(Strange())
    with pytest.raises(UnknownRouteError, match="Strange"):
        flatten_routes(app.routes)


def test_without_the_public_iterator_an_included_router_is_an_unknown_container_not_a_skip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If `iter_route_contexts` ever disappeared from a FastAPI that still wraps includes, the wrapper must stop the
    check, not vanish from it."""
    router = APIRouter(prefix="/v1")
    router.get("/x")(ok)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.include_router(router)
    if type(app.routes[0]).__name__ != "_IncludedRouter":
        pytest.skip("this FastAPI expands included routers already")  # the layout the fallback exists for
    monkeypatch.setattr(routes, "_iter_route_contexts", None)
    with pytest.raises(UnknownRouteError, match="_IncludedRouter"):
        flatten_routes(app.routes)


def test_effective_route_path_falls_back_and_tolerates_junk() -> None:
    assert effective_route_path({}) is None
    assert effective_route_path({"fastapi": "not a dict"}) is None
    declared = type("R", (), {"path": "/declared"})()
    assert effective_route_path({"route": declared}) == "/declared"
    effective = type("C", (), {"path": "/v1/full"})()
    assert effective_route_path({"route": declared, "fastapi": {"effective_route_context": effective}}) == "/v1/full"
    empty = type("C", (), {"path": ""})()
    assert effective_route_path({"route": declared, "fastapi": {"effective_route_context": empty}}) == "/declared"
