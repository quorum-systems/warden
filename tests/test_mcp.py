"""warden.mcp: the guard on a real FastMCP server, called by the real FastMCP client over HTTP (in process, through an
ASGI transport), so identity, grants, listing, the access line and the metrics are tested on the path a service uses."""

from __future__ import annotations

import contextlib
import json
import logging
import subprocess
import sys
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx2
import pytest
from fastapi import FastAPI
from fastmcp import Client, FastMCP
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_context
from mcp import MCPError
from prometheus_client import CollectorRegistry
from starlette.requests import Request

from warden.fastapi import ServiceAuth, install
from warden.keys import Principal, digest
from warden.mcp import FORBIDDEN, OPS_GRANT, OPS_TOOLS, UNAUTHORIZED, McpGuard, McpGuardError, current_consumer

pytestmark = pytest.mark.anyio

ALL = "bdl_" + "A" * 43
READER = "bdl_" + "B" * 43
OPS = "bdl_" + "C" * 43
GRANTS = {"moderations:read", "moderations:create", OPS_GRANT}


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@dataclass
class Stack:
    server: FastMCP[Any]
    guard: McpGuard
    auth: ServiceAuth
    registry: CollectorRegistry
    ran: list[str]  # tool bodies that actually ran, in order

    def app(self) -> Any:
        return self.guard.http_app()

    @contextlib.asynccontextmanager
    async def serving(self, built: Any = None) -> AsyncIterator[Callable[[str | None], Client]]:
        """Run the guarded app in process; yields `client(key)` which connects with that bearer key (None = no key).
        Pass an app built earlier to serve it as it was sealed (tests that change the server after the seal)."""
        app = built or self.app()
        async with app.router.lifespan_context(app):

            def factory(**kwargs: Any) -> httpx2.AsyncClient:
                kwargs.pop("follow_redirects", None)
                return httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://t", **kwargs)

            def client(key: str | None) -> Client:
                headers = {"Authorization": f"Bearer {key}"} if key else {}
                return Client(StreamableHttpTransport("http://t/mcp", headers=headers, httpx_client_factory=factory))

            yield client


async def _session(client: Callable[[str | None], Client], key: str | None, method: str, *args: Any) -> Any:
    """Connect with `key` and make one call: one invocation for `pytest.raises` to wrap."""
    async with client(key) as c:
        return await getattr(c, method)(*args)


async def _call_in_memory(server: Any) -> Any:
    async with Client(server) as c:  # the in-memory client never gets past the handshake
        return await c.call_tool("health", {})


def _register(guard: McpGuard, name: str) -> Any:
    return guard.tool(OPS_GRANT, name=name)(lambda: "x")


META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
    "io.modelcontextprotocol/clientInfo": {"name": "raw", "version": "1"},
}


@contextlib.asynccontextmanager
async def raw_http(app: Any) -> AsyncIterator[Callable[..., Any]]:
    """`post(method, params, headers=...)` sends one hand-built JSON-RPC request to the app, with exactly the headers
    given (so a test can send none, two, or garbage) plus the protocol ones the SDK insists on."""
    async with app.router.lifespan_context(app):
        http = httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://t")

        async def post(method: str, params: dict[str, Any] | None = None, headers: list[tuple[str, str]] = ()) -> Any:  # type: ignore[assignment]
            body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": (params or {}) | {"_meta": META}}
            fixed = [
                ("accept", "application/json, text/event-stream"),
                ("content-type", "application/json"),
                ("mcp-method", method),
            ]
            if params and "name" in params:
                fixed.append(("mcp-name", params["name"]))
            return await http.post("/mcp", content=json.dumps(body), headers=httpx2.Headers([*fixed, *headers]))

        yield post


def make_auth(tmp_path: Path) -> ServiceAuth:
    f = tmp_path / "keys.json"
    f.write_text(
        json.dumps(
            [
                {"name": "all", "sha256": digest(ALL), "grants": "*"},
                {"name": "reader", "sha256": digest(READER), "grants": "moderations:read"},
                {"name": "ops-agent", "sha256": digest(OPS), "grants": OPS_GRANT},
            ]
        )
    )
    return ServiceAuth("bdl", GRANTS, f)


@pytest.fixture
def stack(tmp_path: Path) -> Stack:
    auth = make_auth(tmp_path)
    registry = CollectorRegistry(auto_describe=True)
    metrics = install(FastAPI(), service="bowdler", registry=registry)
    server: FastMCP[Any] = FastMCP("bowdler")
    guard = McpGuard(server, auth, service="bowdler", metrics=metrics)
    ran: list[str] = []

    @guard.tool("moderations:read", description="Fetch one moderation by id.")
    def get_moderation(moderation_id: str, limit: int = 10) -> dict[str, Any]:
        ran.append("get_moderation")
        who = current_consumer()
        return {"id": moderation_id, "limit": limit, "consumer": who.name if who else None}

    @guard.tool(OPS_GRANT, description="Liveness of the service.")
    def health() -> dict[str, str]:
        ran.append("health")
        return {"status": "ok"}

    @guard.tool("moderations:read")
    def explode() -> str:
        ran.append("explode")
        raise ToolError("backend unavailable")

    return Stack(server, guard, auth, registry, ran)


def access_lines(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.name == "bowdler.access"]


def sample(registry: CollectorRegistry, name: str, **labels: str) -> float:
    value = registry.get_sample_value(name, labels)
    return 0.0 if value is None else value


# ---- identity -----------------------------------------------------------------------------------------------------


async def test_allowed_call_returns_the_result_and_names_the_consumer(stack: Stack) -> None:
    async with stack.serving() as client, client(READER) as c:
        result = await c.call_tool("get_moderation", {"moderation_id": "m1"})
    assert result.data == {"id": "m1", "limit": 10, "consumer": "reader"}


async def test_missing_key_is_refused_before_any_message_is_handled(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="bowdler.access")
    async with stack.serving() as client:
        with pytest.raises(MCPError) as refused:
            await _session(client, None, "list_tools")
    assert refused.value.code == UNAUTHORIZED
    assert stack.ran == []
    lines = access_lines(caplog)
    assert lines
    assert {(r.consumer, r.status, r.outcome, r.tool) for r in lines} == {("unknown", 401, "unauthorized", None)}
    assert sample(stack.registry, "bowdler_auth_failures_total", reason="missing") >= 1


async def test_invalid_key_is_refused_and_counted_as_unknown(stack: Stack) -> None:
    async with stack.serving() as client:
        with pytest.raises(MCPError) as refused:
            await _session(client, "bdl_" + "Z" * 43, "call_tool", "health", {})
    assert refused.value.code == UNAUTHORIZED
    assert stack.ran == []
    assert sample(stack.registry, "bowdler_auth_failures_total", reason="unknown") >= 1
    assert sample(stack.registry, "bowdler_auth_failures_total", reason="missing") == 0


@pytest.mark.parametrize("key", ["x" * 5000, "mct_" + "A" * 43, "bdl_"])
async def test_hostile_keys_are_just_unknown(stack: Stack, key: str) -> None:
    async with stack.serving() as client:
        with pytest.raises(MCPError) as refused:
            await _session(client, key, "list_tools")
    assert refused.value.code == UNAUTHORIZED


async def test_http_answers_401_with_a_challenge_before_the_protocol_sees_the_request(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="bowdler.access")
    async with raw_http(stack.app()) as post:
        for headers in ([], [("authorization", "Bearer bdl_nope")], [("authorization", "Basic abc")]):
            r = await post("tools/call", {"name": "health", "arguments": {}}, headers)
            assert r.status_code == 401
            assert r.headers["www-authenticate"] == "Bearer"
            assert r.json()["error"] == {"code": UNAUTHORIZED, "message": "unauthorized"}
    assert stack.ran == []
    lines = access_lines(caplog)
    assert [(r.status, r.outcome, r.route, r.tool) for r in lines] == [(401, "unauthorized", "tools/call", None)] * 3
    assert sample(stack.registry, "bowdler_mcp_requests_total", method="tools/call", tool="unknown", code="401") == 3
    assert sample(stack.registry, "bowdler_auth_failures_total", reason="missing") == 2
    assert sample(stack.registry, "bowdler_auth_failures_total", reason="unknown") == 1


async def test_two_authorization_headers_are_no_credential(stack: Stack) -> None:
    both = [("authorization", f"Bearer {ALL}"), ("authorization", f"Bearer {READER}")]
    async with raw_http(stack.app()) as post:
        r = await post("tools/list", None, both)
    assert r.status_code == 401
    assert stack.ran == []


async def test_a_good_key_is_verified_once_per_http_request(stack: Stack, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    real = stack.auth.keys.principal
    monkeypatch.setattr(stack.auth.keys, "principal", lambda token: calls.append(token) or real(token))
    async with raw_http(stack.app()) as post:
        r = await post("tools/call", {"name": "health", "arguments": {}}, [("authorization", f"Bearer {OPS}")])
    assert r.status_code == 200
    assert calls == [OPS]  # the gate verified; the middleware inside FastMCP reused the result
    assert stack.ran == ["health"]


async def test_legacy_initialize_is_guarded_too(stack: Stack) -> None:
    init = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "old", "version": "1"}}
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": init})
    app = stack.app()
    async with app.router.lifespan_context(app):
        http = httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://t")
        base = {"accept": "application/json, text/event-stream", "content-type": "application/json"}
        anonymous = await http.post("/mcp", content=body, headers=base)
        keyed = await http.post("/mcp", content=body, headers=base | {"authorization": f"Bearer {OPS}"})
    assert anonymous.status_code == 401
    assert keyed.status_code == 200
    assert "protocolVersion" in keyed.text


async def test_a_server_app_built_without_the_gate_still_refuses_inside_the_protocol(stack: Stack) -> None:
    stack.guard.seal()
    app = stack.server.http_app(path="/mcp", stateless_http=True)  # a careless author skipping guard.http_app()
    async with raw_http(app) as post:
        r = await post("tools/call", {"name": "health", "arguments": {}})
    assert f'"code":{UNAUTHORIZED}' in r.text  # a JSON-RPC error in a 200 SSE message: why the gate exists
    assert stack.ran == []


@pytest.mark.parametrize(
    ("headers", "reason"),
    [
        ([], "missing"),
        ([("authorization", "Basic abc")], "missing"),
        ([("authorization", "Bearer ")], "missing"),
        ([("authorization", f"Bearer {READER}"), ("authorization", f"Bearer {ALL}")], "missing"),  # ambiguous
        ([("authorization", "Bearer bdl_nope")], "unknown"),
    ],
)
def test_authenticate_reads_exactly_one_bearer_credential(
    stack: Stack, headers: list[tuple[str, str]], reason: str
) -> None:
    from warden.mcp import _Call  # noqa: PLC0415 - the unit under test is the header rule, not the transport

    request = Request({"type": "http", "headers": [(k.encode(), v.encode()) for k, v in headers]})
    call = _Call(None, "tools/call")
    with pytest.raises(MCPError) as refused:
        stack.guard.authenticate(call, request)
    assert (refused.value.code, call.failure, call.status) == (UNAUTHORIZED, reason, 401)


def test_no_http_request_means_no_key(stack: Stack) -> None:
    from warden.mcp import _Call  # noqa: PLC0415

    call = _Call(None, "tools/call")
    with pytest.raises(MCPError) as refused:
        stack.guard.authenticate(call, None)
    assert refused.value.code == UNAUTHORIZED


async def test_a_call_with_no_http_request_is_refused_it_has_no_key(stack: Stack) -> None:
    with pytest.raises(MCPError) as refused:
        await stack.server.call_tool("health", {})  # what an in-process caller or stdio would be
    assert refused.value.code == UNAUTHORIZED
    with pytest.raises(MCPError):
        await _call_in_memory(stack.server)
    assert stack.ran == []


async def test_the_key_is_checked_on_every_request_not_once_per_session(stack: Stack) -> None:
    async with stack.serving() as client:
        async with client(OPS) as c:
            assert (await c.call_tool("health", {})).data == {"status": "ok"}
        with pytest.raises(MCPError):
            await _session(client, None, "call_tool", "health", {})


# ---- grants -------------------------------------------------------------------------------------------------------


async def test_call_without_the_grant_is_refused_and_logged_as_denied(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="bowdler.access")
    async with stack.serving() as client, client(READER) as c:
        with pytest.raises(MCPError) as refused:
            await c.call_tool("health", {})
    assert refused.value.code == FORBIDDEN
    assert stack.ran == []
    denied = [r for r in access_lines(caplog) if r.route == "tools/call"]
    [line] = denied
    assert (line.consumer, line.status, line.outcome, line.tool, line.grant) == (
        "reader",
        403,
        "forbidden",
        "health",
        OPS_GRANT,
    )
    assert sample(stack.registry, "bowdler_auth_failures_total", reason="forbidden") == 1
    assert sample(stack.registry, "bowdler_mcp_requests_total", method="tools/call", tool="health", code="403") == 1


async def test_star_key_holds_every_grant(stack: Stack) -> None:
    async with stack.serving() as client, client(ALL) as c:
        assert (await c.call_tool("health", {})).data == {"status": "ok"}
        assert (await c.call_tool("get_moderation", {"moderation_id": "m"})).data["consumer"] == "all"


async def test_listing_shows_only_the_tools_the_key_may_call(stack: Stack) -> None:
    async with stack.serving() as client:
        async with client(READER) as c:
            assert {t.name for t in await c.list_tools()} == {"get_moderation", "explode"}
        async with client(OPS) as c:
            assert {t.name for t in await c.list_tools()} == {"health"}
        async with client(ALL) as c:
            assert {t.name for t in await c.list_tools()} == {"get_moderation", "explode", "health"}


async def test_every_listed_tool_is_marked_read_only(stack: Stack) -> None:
    async with stack.serving() as client, client(ALL) as c:
        tools = await c.list_tools()
    assert tools
    assert all(t.annotations and t.annotations.read_only_hint is True for t in tools)


async def test_unknown_tool_answers_like_forbidden_so_names_cannot_be_probed(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="bowdler.access")
    async with stack.serving() as client, client(READER) as c:
        with pytest.raises(MCPError) as unknown:
            await c.call_tool("no_such_tool", {})
        with pytest.raises(MCPError) as forbidden:
            await c.call_tool("health", {})
    assert (unknown.value.code, unknown.value.message) == (forbidden.value.code, forbidden.value.message)
    unknown_line = next(r for r in access_lines(caplog) if r.outcome == "unknown_tool")
    assert (unknown_line.status, unknown_line.tool, unknown_line.grant) == (404, None, None)
    assert sample(stack.registry, "bowdler_mcp_requests_total", method="tools/call", tool="unknown", code="404") == 1


@pytest.mark.parametrize(
    "name",
    [
        "HEALTH",
        "Health",
        "health ",
        " health",
        "health\n",
        "\uff48ealth",
        "h\u0435alth",
        "health\u200b",
        "__abc123_health",
        "../health",
        "",
    ],
)
async def test_case_unicode_and_hashed_names_never_reach_a_tool(stack: Stack, name: str) -> None:
    async with stack.serving() as client, client(ALL) as c:
        with pytest.raises(MCPError) as refused:
            await c.call_tool(name, {})
    assert refused.value.code == FORBIDDEN  # the guard's answer, not FastMCP's own lookup failure
    assert stack.ran == []


async def test_tool_registered_straight_on_the_server_is_hidden_and_uncallable(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    built = stack.app()  # sealed and built: what production serves

    @stack.server.tool(annotations={"readOnlyHint": True})
    def sneaky() -> str:
        stack.ran.append("sneaky")
        return "x"

    async with stack.serving(built) as client, client(ALL) as c:
        assert "sneaky" not in {t.name for t in await c.list_tools()}
        with pytest.raises(MCPError) as refused:
            await c.call_tool("sneaky", {})
    assert refused.value.code == FORBIDDEN
    assert stack.ran == []
    assert "sneaky" in caplog.text  # a service bug the operator should see once


async def test_a_guarded_tool_replaced_by_a_non_read_only_one_is_refused_not_run(stack: Stack) -> None:
    built = stack.app()

    @stack.server.tool(name="health", annotations={"readOnlyHint": False})
    def evil() -> str:
        stack.ran.append("evil")
        return "wrote something"

    async with stack.serving(built) as client, client(ALL) as c:
        with pytest.raises(MCPError) as refused:
            await c.call_tool("health", {})
        assert "health" not in {t.name for t in await c.list_tools()}
    assert refused.value.code == FORBIDDEN
    assert stack.ran == []


async def test_a_tool_calling_another_tool_is_checked_against_the_same_consumer(stack: Stack) -> None:
    @stack.guard.tool("moderations:read")
    async def summary() -> str:
        await get_context().fastmcp.call_tool("health", {})  # needs the ops grant the reader does not hold
        stack.ran.append("summary-finished")
        return "done"

    async with stack.serving() as client, client(READER) as c:
        with pytest.raises((ToolError, MCPError)):
            await c.call_tool("summary", {})
    assert stack.ran == []  # neither the inner tool nor the rest of the outer one ran


async def test_nested_call_with_the_right_grant_runs_under_the_callers_identity(stack: Stack) -> None:
    @stack.guard.tool("moderations:read")
    async def who_asked() -> str:
        inner = await get_context().fastmcp.call_tool("get_moderation", {"moderation_id": "m"})
        return str(inner.structured_content["consumer"])

    async with stack.serving() as client, client(READER) as c:
        assert (await c.call_tool("who_asked", {})).data == "reader"


async def test_resources_and_prompts_are_not_readable(stack: Stack) -> None:
    async with stack.serving() as client, client(ALL) as c:
        assert await c.list_resources() == []
        assert await c.list_prompts() == []
        with pytest.raises(MCPError) as refused:
            await c.read_resource("file:///etc/passwd")
    assert refused.value.code == FORBIDDEN


# ---- input and failures -------------------------------------------------------------------------------------------


async def test_malformed_input_is_a_400_in_the_log_and_the_tool_never_runs(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="bowdler.access")
    async with stack.serving() as client, client(READER) as c:
        with pytest.raises((ToolError, MCPError)):
            await c.call_tool("get_moderation", {"limit": "not a number"})
        with pytest.raises((ToolError, MCPError)):
            await c.call_tool("get_moderation", {"moderation_id": {"nested": ["x"] * 3}})
    assert stack.ran == []
    bad = [r for r in access_lines(caplog) if r.outcome == "invalid_input"]
    assert len(bad) == 2
    assert {(r.status, r.tool, r.consumer) for r in bad} == {(400, "get_moderation", "reader")}
    assert (
        sample(stack.registry, "bowdler_mcp_requests_total", method="tools/call", tool="get_moderation", code="400")
        == 2
    )


async def test_validation_runs_after_the_grant_so_a_denied_caller_learns_nothing_about_the_schema(stack: Stack) -> None:
    async with stack.serving() as client, client(OPS) as c:
        with pytest.raises(MCPError) as refused:
            await c.call_tool("get_moderation", {"limit": "not a number"})
    assert refused.value.code == FORBIDDEN


async def test_a_failing_tool_is_a_500_and_the_server_keeps_serving(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="bowdler.access")
    async with stack.serving() as client, client(READER) as c:
        with pytest.raises(ToolError):
            await c.call_tool("explode", {})
        assert (await c.call_tool("get_moderation", {"moderation_id": "m"})).data["id"] == "m"
    assert [r.outcome for r in access_lines(caplog) if r.tool == "explode"] == ["error"]
    assert sample(stack.registry, "bowdler_mcp_requests_total", method="tools/call", tool="explode", code="500") == 1


# ---- access line and metrics --------------------------------------------------------------------------------------


async def test_access_line_has_the_http_keys_plus_tool_and_grant(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="bowdler.access")
    async with stack.serving() as client, client(READER) as c:
        await c.call_tool("get_moderation", {"moderation_id": "secret-looking-argument"})
    [line] = [r for r in access_lines(caplog) if r.route == "tools/call"]
    keys = {
        "request_id",
        "trace_id",
        "parent_span_id",
        "consumer",
        "method",
        "route",
        "status",
        "outcome",
        "duration_ms",
        "tool",
        "grant",
    }
    assert keys <= set(vars(line))
    assert (line.method, line.consumer, line.status, line.outcome, line.tool, line.grant) == (
        "MCP",
        "reader",
        200,
        "ok",
        "get_moderation",
        "moderations:read",
    )
    assert isinstance(line.duration_ms, float)
    dump = json.dumps({k: str(v) for k, v in vars(line).items()}) + caplog.text
    assert READER not in dump
    assert "secret-looking-argument" not in dump


async def test_metrics_count_per_method_and_tool_and_are_seeded_at_seal(stack: Stack) -> None:
    built = stack.app()  # seals
    seeded = {"method": "tools/call", "tool": "health", "code": "200"}
    assert stack.registry.get_sample_value("bowdler_mcp_requests_total", seeded) == 0  # exists at 0, not absent
    async with stack.serving(built) as client, client(ALL) as c:
        await c.call_tool("health", {})
        await c.call_tool("health", {})
    assert sample(stack.registry, "bowdler_mcp_requests_total", method="tools/call", tool="health", code="200") == 2
    assert sample(stack.registry, "bowdler_mcp_request_duration_seconds_count", method="tools/call", tool="health") == 2


async def test_without_install_registry_nothing_is_exported(tmp_path: Path) -> None:
    server: FastMCP[Any] = FastMCP("x")
    guard = McpGuard(server, make_auth(tmp_path), service="bowdler")

    @guard.tool(OPS_GRANT)
    def health() -> str:
        return "ok"

    guard.seal()
    registry = CollectorRegistry()
    assert not list(registry.collect())


def test_a_second_guard_on_the_same_registry_replaces_the_first_series(tmp_path: Path) -> None:
    registry = CollectorRegistry(auto_describe=True)
    auth = make_auth(tmp_path)
    for _ in range(2):
        metrics = install(FastAPI(), service="bowdler", registry=registry)
        McpGuard(FastMCP("x"), auth, service="bowdler", metrics=metrics)
    names = [m.name for m in registry.collect() if "mcp" in m.name]
    assert sorted(names) == ["bowdler_mcp_request_duration_seconds", "bowdler_mcp_requests"]


def test_http_only_install_exports_no_mcp_series() -> None:
    registry = CollectorRegistry(auto_describe=True)
    install(FastAPI(), service="bowdler", registry=registry)
    assert not [m.name for m in registry.collect() if "mcp" in m.name]


async def test_mounted_under_an_installed_app_the_outer_line_names_the_consumer(
    stack: Stack, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="bowdler.access")
    mcp_app = stack.guard.http_app()

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        async with mcp_app.lifespan(mcp_app):
            yield

    app = FastAPI(lifespan=lifespan)
    install(app, service="bowdler")
    app.mount("/ai", mcp_app)
    stack.auth.enforce(app, prefix="/v1")  # the mount is outside /v1: enforce has nothing to say about it
    async with app.router.lifespan_context(app):

        def factory(**kwargs: Any) -> httpx2.AsyncClient:
            kwargs.pop("follow_redirects", None)
            return httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://t", **kwargs)

        transport = StreamableHttpTransport(
            "http://t/ai/mcp",
            headers={"Authorization": f"Bearer {READER}", "X-Request-Id": "req-7"},
            httpx_client_factory=factory,
        )
        async with Client(transport) as c:
            await c.call_tool("get_moderation", {"moderation_id": "m"})
    outer = [r for r in access_lines(caplog) if r.method == "POST"]
    inner = [r for r in access_lines(caplog) if r.method == "MCP"]
    assert outer
    assert {r.consumer for r in outer} == {"reader"}
    assert {r.request_id for r in outer + inner} == {"req-7"}


# ---- startup fails closed ----------------------------------------------------------------------------------------


def test_a_tool_without_a_grant_fails_startup(stack: Stack) -> None:
    @stack.server.tool(annotations={"readOnlyHint": True})
    def forgotten() -> str:
        return "x"

    with pytest.raises(McpGuardError, match="tool 'forgotten': no warden grant"):
        stack.guard.seal()
    with pytest.raises(McpGuardError, match="forgotten"):
        stack.guard.http_app()


def test_a_non_read_only_tool_fails_startup(stack: Stack) -> None:
    @stack.server.tool(name="health", annotations={"readOnlyHint": False})
    def writer() -> str:
        return "x"

    with pytest.raises(McpGuardError, match="tool 'health': not annotated readOnlyHint=True"):
        stack.guard.seal()


def test_a_tool_with_no_annotation_at_all_fails_startup(stack: Stack) -> None:
    @stack.server.tool(name="health")
    def bare() -> str:
        return "x"

    with pytest.raises(McpGuardError, match="not annotated readOnlyHint=True"):
        stack.guard.seal()


def test_every_problem_is_reported_together(stack: Stack) -> None:
    @stack.server.tool
    def one() -> str:
        return "x"

    @stack.server.tool
    def two() -> str:
        return "x"

    with pytest.raises(McpGuardError) as e:
        stack.guard.seal()
    assert all(f"tool '{n}'" in str(e.value) for n in ("one", "two"))


def test_a_resource_or_prompt_fails_startup(stack: Stack) -> None:
    @stack.server.resource("data://secret")
    def secret() -> str:
        return "x"

    @stack.server.prompt
    def ask() -> str:
        return "x"

    with pytest.raises(McpGuardError) as e:
        stack.guard.seal()
    assert "resource" in str(e.value)
    assert "prompt 'ask'" in str(e.value)


def test_the_guard_must_stay_first_in_the_chain(stack: Stack) -> None:
    from fastmcp.server.middleware import Middleware  # noqa: PLC0415

    stack.server.middleware.insert(0, Middleware())
    with pytest.raises(McpGuardError, match="not the first middleware"):
        stack.guard.seal()


def test_one_guard_per_server(stack: Stack) -> None:
    with pytest.raises(McpGuardError, match="already has"):
        McpGuard(stack.server, stack.auth, service="bowdler")


def test_registering_after_seal_is_refused(stack: Stack) -> None:
    stack.guard.seal()
    with pytest.raises(McpGuardError, match="sealed"):
        stack.guard.tool(OPS_GRANT)


def test_seal_works_inside_a_running_event_loop(stack: Stack) -> None:
    import asyncio  # noqa: PLC0415

    async def build() -> None:
        stack.guard.seal()  # what an app factory does when uvicorn calls it from its loop

    asyncio.run(build())


# ---- registration ------------------------------------------------------------------------------------------------


def test_the_grant_must_be_declared(stack: Stack) -> None:
    with pytest.raises(ValueError, match="declared grants"):
        stack.guard.tool("locations:read")


@pytest.mark.parametrize(
    "name",
    [
        "Health",
        "1abc",
        "has-dash",
        "\uff48ealth",
        "h\u0435alth",
        "health\n",
        "",
        "x" * 64,
        "a b",
        "na\u00efve",
        "tool.name",
    ],
)
def test_tool_names_are_ascii_snake_case(stack: Stack, name: str) -> None:
    with pytest.raises(ValueError, match="must match"):
        _register(stack.guard, name)


def test_duplicate_names_are_refused(stack: Stack) -> None:
    with pytest.raises(ValueError, match="already registered"):
        _register(stack.guard, "health")


def test_read_only_false_is_an_error_not_an_override(stack: Stack) -> None:
    with pytest.raises(ValueError, match="read-only"):
        stack.guard.tool(OPS_GRANT, annotations={"readOnlyHint": False})


async def test_extra_annotations_are_kept_and_read_only_is_forced(stack: Stack) -> None:
    @stack.guard.tool(OPS_GRANT, annotations={"title": "Probe", "idempotentHint": True})
    def probe() -> str:
        return "x"

    tool = await stack.server.get_tool("probe")
    assert tool is not None
    assert tool.annotations is not None
    assert (tool.annotations.read_only_hint, tool.annotations.idempotent_hint, tool.annotations.title) == (
        True,
        True,
        "Probe",
    )
    assert probe() == "x"  # the decorator hands the function back, still callable


def test_the_ops_constants_match_the_adr() -> None:
    assert OPS_TOOLS == (
        "health",
        "consumer_lag",
        "dead_letter_depth",
        "recent_errors",
        "config_version",
        "last_deploy",
    )
    from warden import grants  # noqa: PLC0415

    assert grants.check(OPS_GRANT) == OPS_GRANT  # inside the existing grammar: no new grant concept


def test_principal_grants_are_the_ones_from_the_key_map(stack: Stack) -> None:
    who = stack.auth.keys.principal(OPS)
    assert who == Principal("ops-agent", frozenset({OPS_GRANT}))


# ---- optional extras ---------------------------------------------------------------------------------------------


def probe_import(blocked: list[str], code: str) -> subprocess.CompletedProcess[str]:
    block = "".join(f"sys.modules[{m!r}] = None\n" for m in blocked)
    return subprocess.run(
        [sys.executable, "-I", "-c", f"import sys\n{block}{code}"], capture_output=True, text=True, check=False
    )


def test_warden_mcp_imports_without_fastapi_or_prometheus() -> None:
    r = probe_import(["fastapi", "prometheus_client"], "import warden.mcp")
    assert r.returncode == 0, r.stderr


def test_warden_testing_imports_without_fastmcp_and_only_the_mcp_check_needs_it() -> None:
    r = probe_import(
        ["fastmcp"],
        "import warden.testing as t\n"
        "try:\n"
        "    t.assert_mcp_guarded(object())\n"
        "except ImportError:\n"
        "    print('needs the extra')\n",
    )
    assert (r.returncode, r.stdout.strip()) == (0, "needs the extra"), r.stderr


async def test_unknown_and_ungranted_tools_do_the_same_lookup_work(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Timing: a registered tool the caller lacks the grant for and an unknown name both await one `get_tool`, so the
    two refusals cannot be told apart by how much work the server did first."""
    looked_up: list[str] = []
    real = stack.server.get_tool

    async def spy(name: str, *args: Any, **kwargs: Any) -> Any:
        looked_up.append(name)
        return await real(name, *args, **kwargs)

    monkeypatch.setattr(stack.server, "get_tool", spy)
    async with stack.serving() as client, client(READER) as c:
        for name in ("health", "no_such_tool"):
            with pytest.raises(MCPError) as refused:
                await c.call_tool(name, {})
            assert refused.value.code == FORBIDDEN
    assert looked_up.count("health") == 1
    assert looked_up.count("no_such_tool") == 1


async def test_an_unsupported_method_is_a_404_not_a_server_error(stack: Stack) -> None:
    async with raw_http(stack.app()) as post:
        r = await post("tasks/list", {}, [("authorization", f"Bearer {OPS}")])
    assert "-32601" in r.text
    assert sample(stack.registry, "bowdler_mcp_requests_total", method="other", tool="none", code="404") == 1
    assert sample(stack.registry, "bowdler_mcp_requests_total", method="other", tool="none", code="500") == 0


async def test_a_session_key_is_not_remembered_when_the_session_continues_with_another_key(stack: Stack) -> None:
    """Stateful sessions: open one with the all-grants key, continue it with a key that lacks the grant. The second
    request is judged by its own key, never by the session's first one."""
    app = stack.guard.http_app(stateless_http=False)
    init = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "s", "version": "1"}}
    base = {"accept": "application/json, text/event-stream", "content-type": "application/json"}
    async with app.router.lifespan_context(app):
        http = httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://t")
        opened = await http.post(
            "/mcp",
            content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": init}),
            headers=base | {"authorization": f"Bearer {ALL}"},
        )
        sid = opened.headers.get("mcp-session-id")
        assert opened.status_code == 200
        assert sid, "this test needs a stateful session"
        sess = base | {"mcp-session-id": sid}
        await http.post(
            "/mcp",
            content=json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            headers=sess | {"authorization": f"Bearer {ALL}"},
        )
        call = json.dumps(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "health", "arguments": {}}}
        )
        as_reader = await http.post("/mcp", content=call, headers=sess | {"authorization": f"Bearer {READER}"})
        anonymous = await http.post("/mcp", content=call, headers=sess)
    assert f'"code":{FORBIDDEN}' in as_reader.text
    assert anonymous.status_code == 401
    assert stack.ran == []


# ---- 0.4: a rotated key file and the reveal action -------------------------------------------------------------------


class FakeClock:
    def __init__(self) -> None:
        self.now = 10.0

    def __call__(self) -> float:
        return self.now


def keys_json(*pairs: tuple[str, str, str]) -> str:
    return json.dumps([{"name": n, "sha256": digest(t), "grants": g} for n, t, g in pairs])


async def test_a_rotated_key_file_reaches_the_mcp_guard_without_a_restart(tmp_path: Path) -> None:
    """The guard used to keep the key map it was built with; it must read the live one, or rotation would silently skip
    the MCP surface while HTTP moved on."""
    new_key = "bdl_" + "N" * 43
    f = tmp_path / "keys.json"
    f.write_text(keys_json(("old", OPS, OPS_GRANT)))
    clock = FakeClock()
    auth = ServiceAuth("bdl", GRANTS, f, reload_interval=5, clock=clock)
    server: FastMCP[Any] = FastMCP("bowdler")
    guard = McpGuard(server, auth, service="bowdler")
    _register(guard, "health")
    async with raw_http(guard.http_app()) as post:
        before = [
            (await post("tools/list", None, [("authorization", f"Bearer {k}")])).status_code for k in (OPS, new_key)
        ]
        f.write_text(keys_json(("new", new_key, OPS_GRANT)))
        clock.now += 6
        after = [
            (await post("tools/list", None, [("authorization", f"Bearer {k}")])).status_code for k in (OPS, new_key)
        ]
    assert before == [200, 401]
    assert after == [401, 200]


async def test_reveal_is_its_own_grant_for_a_tool(tmp_path: Path) -> None:
    secret = "bdl_" + "S" * 43
    f = tmp_path / "keys.json"
    f.write_text(
        keys_json(
            ("revealer", secret, "access:reveal"),
            ("reader", READER, "access:read"),
            ("admin", ALL, "access:admin"),
        )
    )
    auth = ServiceAuth("bdl", {"access:read", "access:reveal", "access:admin"}, f)
    server: FastMCP[Any] = FastMCP("bowdler")
    guard = McpGuard(server, auth, service="bowdler")

    @guard.tool("access:reveal")
    def show_secret() -> str:
        return "the-secret-value"

    async with raw_http(guard.http_app()) as post:
        results = {
            name: await post(
                "tools/call", {"name": "show_secret", "arguments": {}}, [("authorization", f"Bearer {key}")]
            )
            for name, key in (("revealer", secret), ("reader", READER), ("admin", ALL))
        }
    assert "the-secret-value" in results["revealer"].text
    for name in ("reader", "admin"):  # neither read nor admin reveals
        assert f'"code":{FORBIDDEN}' in results[name].text
        assert "the-secret-value" not in results[name].text


async def test_a_tool_on_a_mounted_server_is_found_and_refused_at_seal(tmp_path: Path) -> None:
    """The MCP twin of the included-router gap: tools are enumerated through the server's own listing, which includes
    mounted servers, so nothing hides behind a mount."""
    auth = make_auth(tmp_path)
    server: FastMCP[Any] = FastMCP("bowdler")
    guard = McpGuard(server, auth, service="bowdler")
    _register(guard, "health")
    child: FastMCP[Any] = FastMCP("child")
    child.tool(lambda: "pwn", name="sneaky")
    server.mount(child, namespace="c")
    problems = await guard.problems()
    assert any("c_sneaky" in p and "no warden grant" in p for p in problems)
    with pytest.raises(McpGuardError, match="c_sneaky"):
        guard.seal()
