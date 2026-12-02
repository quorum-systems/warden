"""The public contract of `warden.routes` from 0.5.0: `flatten_app`, `FlatRoute` and `UnknownRouteError`.

These pin what a downstream may depend on under semver: the public names, the field names and types, and the behaviours
(included routers, mounts, frontends, effective dependencies). Everything else in the module is internal and is not
pinned here on purpose."""

import dataclasses
import typing
from pathlib import Path
from typing import Annotated, Any

import pytest
from fastapi import APIRouter, Depends, FastAPI, WebSocket
from starlette.responses import PlainTextResponse
from starlette.routing import BaseRoute, Route

from warden import routes
from warden.routes import FlatRoute, UnknownRouteError, flatten_app

HAS_FRONTEND = hasattr(APIRouter, "frontend")
needs_frontend = pytest.mark.skipif(not HAS_FRONTEND, reason="this FastAPI has no frontend()")
PLAIN_APP: dict[str, Any] = {"docs_url": None, "redoc_url": None, "openapi_url": None}


def leaf_dependency() -> None:
    return None


def middle_dependency(_: Annotated[None, Depends(leaf_dependency)]) -> None:
    return None


def router_dependency() -> None:
    return None


def include_dependency() -> None:
    return None


def app_dependency() -> None:
    return None


def endpoint_dependency() -> None:
    return None


def ok() -> dict[str, str]:
    return {}


def by_path(app: FastAPI) -> dict[str, FlatRoute]:
    return {r.path: r for r in flatten_app(app)}


# ---- the names and the shape ------------------------------------------------------------------------------------


def test_the_public_names_are_exactly_three() -> None:
    assert sorted(routes.__all__) == ["FlatRoute", "UnknownRouteError", "flatten_app"]


def test_the_helpers_that_are_not_public_are_not_in_all() -> None:
    internal = {"flatten_routes", "effective_route_path", "in_scope", "label", "FRONTEND", "FRONTEND_METHODS"}
    assert internal.isdisjoint(routes.__all__)


def test_the_public_fields_have_these_names_and_types() -> None:
    hints = typing.get_type_hints(FlatRoute)
    public = {
        name: hints[name] for name in ("path", "methods", "kind", "mounts", "is_mount", "has_children", "catch_all")
    }
    expected = {
        "path": str,
        "methods": frozenset[str],
        "kind": str,
        "mounts": tuple[str, ...],
        "is_mount": bool,
        "has_children": bool,
        "catch_all": bool,
    }
    assert public == expected


def test_field_order_is_unchanged_so_a_positional_construction_still_works() -> None:
    names = [f.name for f in dataclasses.fields(FlatRoute)]
    assert names == [
        "path",
        "methods",
        "kind",
        "dependant",
        "mounts",
        "is_mount",
        "has_children",
        "catch_all",
        "overrides",
    ]


def test_a_flat_route_is_frozen() -> None:
    [route] = _single_get()
    with pytest.raises(dataclasses.FrozenInstanceError):
        route.path = "/other"  # type: ignore[misc]


def _single_get() -> list[FlatRoute]:
    app = FastAPI(**PLAIN_APP)
    app.get("/x")(ok)
    return flatten_app(app)


def test_flatten_app_returns_a_list_of_flat_routes() -> None:
    found = _single_get()
    assert isinstance(found, list)
    assert [type(r) for r in found] == [FlatRoute]


def test_unknown_route_error_is_a_runtime_error() -> None:
    assert issubclass(UnknownRouteError, RuntimeError)


# ---- behaviours -------------------------------------------------------------------------------------------------


def test_an_included_router_reports_the_full_path_and_the_methods_it_declares() -> None:
    inner = APIRouter(prefix="/b")
    inner.get("/x")(ok)
    inner.post("/x")(ok)
    outer = APIRouter(prefix="/a")
    outer.include_router(inner)
    app = FastAPI(**PLAIN_APP)
    app.include_router(outer, prefix="/v1")
    found = flatten_app(app)
    assert [(r.path, sorted(r.methods), r.kind) for r in found] == [
        ("/v1/a/b/x", ["GET"], "APIRoute"),
        ("/v1/a/b/x", ["POST"], "APIRoute"),
    ]
    assert [(r.mounts, r.is_mount, r.has_children, r.catch_all) for r in found] == [((), False, False, False)] * 2


def test_the_same_router_included_twice_is_two_routes() -> None:
    router = APIRouter()
    router.get("/x")(ok)
    app = FastAPI(**PLAIN_APP)
    app.include_router(router, prefix="/one")
    app.include_router(router, prefix="/two")
    assert sorted(r.path for r in flatten_app(app)) == ["/one/x", "/two/x"]


def test_a_websocket_and_a_plain_starlette_route_are_leaves_with_their_own_kinds() -> None:
    app = FastAPI(**PLAIN_APP)

    @app.websocket("/ws")
    async def ws(socket: WebSocket) -> None:
        await socket.close()

    app.router.routes.append(Route("/plain", lambda request: PlainTextResponse("x")))
    found = by_path(app)
    assert (found["/ws"].kind, sorted(found["/ws"].methods)) == ("APIWebSocketRoute", [])
    assert (found["/plain"].kind, sorted(found["/plain"].methods)) == ("Route", ["GET", "HEAD"])


def test_a_listed_mount_is_a_container_and_its_routes_know_their_mounts() -> None:
    inner = FastAPI(**PLAIN_APP)
    inner.get("/y")(ok)
    app = FastAPI(**PLAIN_APP)
    app.mount("/m", inner)
    found = by_path(app)
    mount, leaf = found["/m"], found["/m/y"]
    assert (mount.kind, mount.is_mount, mount.has_children, mount.catch_all) == ("Mount", True, True, True)
    assert sorted(mount.methods) == []
    assert (leaf.mounts, leaf.is_mount, leaf.catch_all) == (("/m",), False, False)


def test_an_opaque_mount_has_no_children_and_a_root_mount_is_called_slash() -> None:
    app = FastAPI(**PLAIN_APP)
    app.mount("/empty", FastAPI(**PLAIN_APP))
    app.mount("/", FastAPI(**PLAIN_APP))
    found = by_path(app)
    assert (found["/empty"].is_mount, found["/empty"].has_children, found["/empty"].catch_all) == (True, False, True)
    assert "/" in found


def test_a_nested_mount_lists_every_enclosing_mount_outermost_first() -> None:
    innermost = FastAPI(**PLAIN_APP)
    innermost.get("/z")(ok)
    middle = FastAPI(**PLAIN_APP)
    middle.mount("/in", innermost)
    app = FastAPI(**PLAIN_APP)
    app.mount("/out", middle)
    assert by_path(app)["/out/in/z"].mounts == ("/out", "/out/in")


@needs_frontend
def test_a_frontend_is_an_opaque_catch_all_get_and_head_leaf(tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text("<html>")
    router = APIRouter()
    router.frontend("/ui", directory=tmp_path, check_dir=True)
    app = FastAPI(**PLAIN_APP)
    app.include_router(router, prefix="/v1")
    ui = by_path(app)["/v1/ui"]
    assert (ui.kind, sorted(ui.methods), ui.catch_all, ui.is_mount, ui.has_children) == (
        "Frontend",
        ["GET", "HEAD"],
        True,
        False,
        False,
    )


def test_a_route_entry_it_cannot_classify_fails_closed_and_names_the_type() -> None:
    class Strange(BaseRoute):
        path = "/s"

    app = FastAPI(**PLAIN_APP)
    app.router.routes.append(Strange())
    with pytest.raises(UnknownRouteError, match="Strange"):
        flatten_app(app)


# ---- effective dependencies -------------------------------------------------------------------------------------


def names(route: FlatRoute) -> list[str]:
    return [c.__name__ for c in route.dependency_calls()]


def test_dependency_calls_are_the_effective_dependencies_at_every_level() -> None:
    inner = APIRouter(prefix="/b", dependencies=[Depends(router_dependency)])
    inner.get("/x", dependencies=[Depends(endpoint_dependency)])(ok)
    outer = APIRouter(prefix="/a")
    outer.include_router(inner)
    app = FastAPI(**PLAIN_APP, dependencies=[Depends(app_dependency)])
    app.include_router(outer, prefix="/v1", dependencies=[Depends(include_dependency)])
    [route] = flatten_app(app)
    assert sorted(names(route)) == sorted(
        ["app_dependency", "include_dependency", "router_dependency", "endpoint_dependency"]
    )


def test_dependency_calls_include_what_a_dependency_depends_on_each_once() -> None:
    router = APIRouter(dependencies=[Depends(middle_dependency), Depends(leaf_dependency)])
    router.get("/x")(ok)
    app = FastAPI(**PLAIN_APP)
    app.include_router(router)
    [route] = flatten_app(app)
    assert names(route) == ["middle_dependency", "leaf_dependency"]


def test_dependency_calls_are_empty_without_dependencies_and_for_a_mount() -> None:
    app = FastAPI(**PLAIN_APP)
    app.get("/x")(ok)
    app.mount("/m", FastAPI(**PLAIN_APP))
    found = by_path(app)
    assert found["/x"].dependency_calls() == ()
    assert found["/m"].dependency_calls() == ()


def test_dependency_calls_are_the_declared_callables_not_their_overrides() -> None:
    app = FastAPI(**PLAIN_APP)
    app.get("/x", dependencies=[Depends(endpoint_dependency)])(ok)
    app.dependency_overrides[endpoint_dependency] = app_dependency
    [route] = flatten_app(app)
    assert route.dependency_calls() == (endpoint_dependency,)


def test_the_endpoint_itself_and_its_parameters_are_not_dependencies() -> None:
    app = FastAPI(**PLAIN_APP)

    @app.get("/x/{item}")
    def endpoint(item: str, q: int = 0) -> dict[str, str]:
        return {}

    [route] = flatten_app(app)
    assert route.dependency_calls() == ()


def test_a_frontend_takes_the_dependencies_of_its_router_include_and_app(tmp_path: Path) -> None:
    if not HAS_FRONTEND:
        pytest.skip("this FastAPI has no frontend()")
    (tmp_path / "index.html").write_text("<html>")
    router = APIRouter(dependencies=[Depends(router_dependency)])
    router.frontend("/ui", directory=tmp_path, check_dir=True)
    app = FastAPI(**PLAIN_APP, dependencies=[Depends(app_dependency)])
    app.include_router(router, prefix="/v1", dependencies=[Depends(include_dependency)])
    assert sorted(names(by_path(app)["/v1/ui"])) == ["app_dependency", "include_dependency", "router_dependency"]
