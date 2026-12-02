"""MCP integration: a warden guard for a FastMCP server. Install with the `mcp` extra (`warden[mcp]`).

Every Quorum service can expose a read-only MCP surface (Locard ADR-0019). This module puts it behind the same keys and
grants as the HTTP routes: the key is the one `warden issue` hands out, verified by the same `HashMap`, and a tool is
callable only by a consumer holding the grant the tool declared.

    auth = ServiceAuth(prefix="bdl", grants={"moderations:read", OPS_GRANT}, keys_file=Path(...))
    metrics = install(app, service="bowdler", registry=REGISTRY)

    mcp = FastMCP("bowdler")
    guard = McpGuard(mcp, auth, service="bowdler", metrics=metrics)

    @guard.tool("moderations:read")                # a domain tool: the resource's own read grant
    def get_moderation(moderation_id: str) -> dict[str, Any]: ...

    @guard.tool(OPS_GRANT)                         # the six ops tools share one grant
    def health() -> dict[str, Any]: ...

    mcp_app = guard.http_app()                     # seals first: refuses to build if any tool is unguarded
    app.mount("/ai", mcp_app)                      # endpoint /ai/mcp; keep it outside /v1 or list it in `public`

Rules the guard enforces, all deny-by-default:

* **Identity.** Every JSON-RPC message (not just tool calls) must carry `Authorization: Bearer <key>` on the HTTP
  request that delivered it. A missing, malformed, duplicated or unknown key is refused before anything else runs, so an
  anonymous caller learns nothing, not even the server's tool list. `McpGuard.http_app` answers such a request with
  HTTP 401 and `WWW-Authenticate: Bearer` before the MCP protocol sees it (a JSON-RPC error inside a 200 would read as
  success to gateways and HTTP metrics); the middleware inside FastMCP makes the same check again for any other way in
  (`mcp.http_app()` built directly, a programmatic call), where the refusal is the JSON-RPC error below. There is no
  session identity: the key is checked on every request, so a session opened with one key cannot be continued with
  another's rights. stdio and in-memory transports carry no key and are refused (use the HTTP transport; tests use
  `fastmcp.Client` over HTTP).
* **Grants.** A tool exists for the guard only if it was registered with `guard.tool(grant)`. `tools/call` is refused
  with `forbidden` unless the consumer holds that grant, and `tools/list` shows only the tools the consumer may call. A
  tool the guard never saw (registered straight on the server, or after `seal`) is neither listed nor callable.
* **Read-only.** `guard.tool` sets `readOnlyHint=True` and refuses `False`. The annotation is checked again at startup
  (`seal`) and on every call, so a tool replaced by a non-read-only one is refused, not run (ADR-0019).
* **Tools only.** Resources and prompts have no grant model yet. Registering one fails `seal`, and reads are refused.

Grant names: the grammar in `warden.grants` is `<resource>:<action>`, so `mcp:ops.health` is not a grant. An MCP tool is
guarded by an ordinary grant: `OPS_GRANT` (`mcp-ops:read`) for the six ops tools in `OPS_TOOLS`, and for a domain tool
the grant of the resource it reads (`moderations:read`), so a key that may read moderations over HTTP may read them over
MCP and `warden grants` needs no new concept. Several tools may share a grant. A service declares the grants it uses in
its `ServiceAuth` and keys file like any other (`warden declare`).

Errors are JSON-RPC errors in the implementation-defined band: `UNAUTHORIZED` (-32010) for a missing or invalid key and
`FORBIDDEN` (-32011) for everything else refused. An unknown tool and a tool the key lacks the grant for get the same
`FORBIDDEN` answer on the wire, so a caller cannot probe which tool names exist; the access line and the metrics still
tell them apart (`outcome` `unknown_tool` vs `forbidden`).

Access line, on logger `<service>.access` (INFO), one per JSON-RPC message, the same keys as the HTTP line plus `tool`
and `grant`: `request_id`, `trace_id`, `parent_span_id`, `consumer` (the key's name, or `unknown`), `method` (always
`MCP`), `route` (the JSON-RPC method, or `other`), `status` (HTTP-style: 200, 400, 401, 403, 404, 500), `outcome`
(`ok`, `unauthorized`, `forbidden`, `unguarded`, `unknown_tool`, `invalid_input`, `error`), `duration_ms`, `tool` (the
registered name, else null), `grant` (what that tool requires, else null). The caller's raw tool name, arguments and
key never reach a log line or a metric label. When the MCP app is mounted under an app that ran
`warden.fastapi.install`, the outer HTTP line (`POST /ai/mcp`) is written too and carries the consumer; add the path to
`unlogged` to keep one.

Residual risk, not closable in-process: `readOnlyHint` is a declaration by the tool's author. A tool that writes anyway,
or calls something that does, passes every check here. The guard narrows who can call it and makes the declaration
mandatory and reviewable; keeping the body honest is code review (and, for the six ops tools, the chassis' own tests).
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
import uuid
from collections.abc import Awaitable, Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TypeVar

import mcp_types as mt
from fastmcp import FastMCP
from fastmcp.exceptions import NotFoundError, ValidationError
from fastmcp.prompts.base import Prompt
from fastmcp.resources.base import Resource
from fastmcp.resources.template import ResourceTemplate
from fastmcp.server.dependencies import get_http_request
from fastmcp.server.middleware import Middleware, MiddlewareContext
from fastmcp.tools.base import Tool, ToolResult
from mcp import MCPError
from pydantic import ValidationError as PydanticValidationError
from starlette.middleware import Middleware as ASGIMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from warden import trace
from warden.keys import Principal, bearer

if TYPE_CHECKING:
    from warden.fastapi import ServiceAuth
    from warden.metrics import AuthFailure, McpMetrics, Metrics

__all__ = [
    "FORBIDDEN",
    "OPS_GRANT",
    "OPS_TOOLS",
    "UNAUTHORIZED",
    "McpGuard",
    "McpGuardError",
    "current_consumer",
    "guard_of",
]

# The grant for the six operational tools every service exposes. One grant for the group: an agent role gets all six or
# none, and `<resource>:<action>` has no room for a per-tool suffix.
OPS_GRANT = "mcp-ops:read"
OPS_TOOLS = ("health", "consumer_lag", "dead_letter_depth", "recent_errors", "config_version", "last_deploy")

UNAUTHORIZED = -32010
FORBIDDEN = -32011
METHOD_NOT_FOUND = -32601  # JSON-RPC: a method this server does not implement (tasks/list, completion/complete, ...)

# ASCII only, lowercase, snake_case. A name outside this is refused at registration and at seal: no case folding, no
# Unicode normalisation and no homoglyph can make two tools look alike or make a request resolve to another tool.
TOOL_NAME = re.compile(r"[a-z][a-z0-9_]{0,62}")
REQUEST_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")  # same rule as warden.fastapi: no '.' or ':'

# JSON-RPC methods that get their own metric label and access-line `route`; anything else a caller sends is `other`, so
# the label set is bounded by this list, never by what a caller types.
MCP_METHODS = frozenset(
    {
        "initialize",
        "server/discover",
        "ping",
        "tools/list",
        "tools/call",
        "resources/list",
        "resources/read",
        "resources/templates/list",
        "prompts/list",
        "prompts/get",
        "completion/complete",
    }
)
OTHER_METHOD = "other"
NO_TOOL = "none"  # the `tool` label of a message that is not a tools/call
UNKNOWN_TOOL = (
    "unknown"  # ... of a tools/call whose name is not a registered tool, or that was refused before it was read
)

# Where the gate leaves the verified consumer on the request, so the middleware inside FastMCP does not verify twice.
# Not `request.state.principal`: that name is the HTTP dependency's, and a different code path set it.
STATE_KEY = "warden_mcp_principal"

F = TypeVar("F", bound=Callable[..., Any])


def _mcp_metrics(service: str, metrics: Metrics | None, buckets: Sequence[float] | None) -> McpMetrics | None:
    """The MCP series, built only when the service passed the `Metrics` that `install` returned (prometheus_client is
    imported on demand, so an HTTP-only service never loads it)."""
    if metrics is None:
        return None
    from warden.metrics import DEFAULT_BUCKETS, McpMetrics  # noqa: PLC0415

    return McpMetrics(service, metrics.registry, buckets or DEFAULT_BUCKETS)


class McpGuardError(RuntimeError):
    """The server is not safe to serve: a tool without a grant or a read-only annotation, a resource or prompt, a bad
    name, or the guard not first in the middleware chain. Raised at startup so a bad service never starts."""


@dataclass(slots=True)
class _Call:
    """One JSON-RPC message in flight. The middleware hooks fill it in; `on_message`'s `finally` logs and counts it."""

    consumer: Principal | None
    method: str
    tool: str | None = None
    grant: str | None = None
    status: int = 500  # what a failure nobody classified becomes
    outcome: str = "error"
    failure: AuthFailure | None = None


_current: ContextVar[_Call | None] = ContextVar("warden_mcp_call", default=None)


def current_consumer() -> Principal | None:
    """The authenticated caller of the MCP message being handled (name and grants), or None outside one. A tool may
    read it, for instance to scope a query; it never has to check the grant itself, the guard already did."""
    call = _current.get()
    return call.consumer if call else None


def guard_of(server: FastMCP[Any]) -> McpGuard | None:
    """The McpGuard on `server`, or None if it has none. For `warden.testing.assert_mcp_guarded`; a service has the
    guard in hand already."""
    return next((m.guard for m in server.middleware if isinstance(m, _GuardMiddleware)), None)


def _read_only(tool: Tool | None) -> bool:
    annotations = tool.annotations if tool is not None else None
    return annotations is not None and annotations.read_only_hint is True


def _run_sync[T](make: Callable[[], Awaitable[T]]) -> T:
    """Run a coroutine from sync startup code, whether or not a loop is already running (uvicorn calls an app factory
    inside one). In that case it runs on a short-lived thread with its own loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_await(make))
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, _await(make)).result()


async def _await[T](make: Callable[[], Awaitable[T]]) -> T:
    return await make()


class _GuardMiddleware(Middleware):
    """The enforcement point. Built and installed by `McpGuard`; not part of the public surface."""

    def __init__(self, guard: McpGuard) -> None:
        self.guard = guard
        self._guard = guard

    async def on_message(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        guard = self._guard
        parent = _current.get()
        call = _Call(parent.consumer if parent else None, _method_label(context.method))
        token = _current.set(call)
        request = _http_request()
        started = time.perf_counter()
        try:
            if call.consumer is None:
                call.consumer = guard.authenticate(call, request)
            try:
                result = await call_next(context)
            except MCPError as exc:
                if getattr(getattr(exc, "error", None), "code", None) == METHOD_NOT_FOUND:
                    call.status, call.outcome = (
                        404,
                        "unknown_method",
                    )  # not a server fault: a valid key must not drive 5xx alerts
                raise
            call.status, call.outcome = 200, "ok"
            return result
        finally:
            _current.reset(token)
            guard.record(call, request, time.perf_counter() - started)

    async def on_call_tool(self, context: MiddlewareContext[mt.CallToolRequestParams], call_next: Any) -> ToolResult:
        call = _current.get()
        if call is None or call.consumer is None:  # on_message always runs first; belt and braces
            raise _deny(UNAUTHORIZED, "unauthorized")
        await self._guard.authorize(call, context.message.name)
        try:
            result: ToolResult = await call_next(context)
        except (ValidationError, PydanticValidationError):
            call.status, call.outcome = 400, "invalid_input"
            raise
        except NotFoundError:
            call.status, call.outcome = 404, "unknown_tool"
            raise
        return result

    async def on_list_tools(self, context: MiddlewareContext[mt.ListToolsRequest], call_next: Any) -> Sequence[Tool]:
        tools: Sequence[Tool] = await call_next(context)
        call = _current.get()
        consumer = call.consumer if call else None
        return self._guard.visible(tools, consumer)

    # Resources and prompts have no grant model: nothing is listed and nothing is readable.
    async def on_list_resources(self, context: Any, call_next: Any) -> Sequence[Resource]:
        return []

    async def on_list_resource_templates(self, context: Any, call_next: Any) -> Sequence[ResourceTemplate]:
        return []

    async def on_list_prompts(self, context: Any, call_next: Any) -> Sequence[Prompt]:
        return []

    async def on_read_resource(self, context: Any, call_next: Any) -> Any:
        raise self._guard.refuse_component()

    async def on_get_prompt(self, context: Any, call_next: Any) -> Any:
        raise self._guard.refuse_component()


class _BearerGate:
    """Pure ASGI, in front of the MCP app: a request without a valid key gets HTTP 401 and a JSON-RPC error body, is
    logged and counted like any refusal, and never reaches the MCP protocol. A request with one is passed on with the
    consumer on `request.state`, so the guard's middleware does not verify again."""

    def __init__(self, app: ASGIApp, guard: McpGuard) -> None:
        self.app = app
        self.guard = guard

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = Request(scope, receive)
        call = _Call(None, _method_label(request.headers.get("mcp-method")))
        started = time.perf_counter()
        try:
            self.guard.authenticate(call, request)
        except MCPError:
            self.guard.record(call, request, time.perf_counter() - started)
            body = {"jsonrpc": "2.0", "id": None, "error": {"code": UNAUTHORIZED, "message": "unauthorized"}}
            await JSONResponse(body, status_code=401, headers={"WWW-Authenticate": "Bearer"})(scope, receive, send)
            return
        await self.app(scope, receive, send)


class McpGuard:
    """Guards one FastMCP server with the keys and grants of one service. See the module docstring for the model.

    `server` is the FastMCP instance to guard; the guard puts its middleware first in the chain. `auth` is the service's
    `ServiceAuth` (its key map and declared grants are used, nothing is copied). `service` names the access logger
    (`<service>.access`) and prefixes the metrics. `metrics` is what `warden.fastapi.install(..., registry=)` returned:
    given it, refusals count in `<service>_auth_failures_total` and the MCP series (see warden.metrics) are added to the
    same registry; without it nothing is recorded, as with `install`. `buckets` are the duration histogram's bounds.

    One guard per server: a second raises `McpGuardError`. Build tools through `tool`; then call `seal` (or
    `http_app`, which seals) once everything is registered."""

    def __init__(
        self,
        server: FastMCP[Any],
        auth: ServiceAuth,
        service: str,
        *,
        metrics: Metrics | None = None,
        buckets: Sequence[float] | None = None,
    ) -> None:
        if any(isinstance(m, _GuardMiddleware) for m in server.middleware):
            raise McpGuardError("this server already has a warden MCP guard")
        self._server = server
        self._auth = auth  # not auth.keys: the key map is replaced when its file changes, so it is read per request
        self._declared = auth.declared
        self._metrics = metrics
        self._mcp_metrics = _mcp_metrics(service, metrics, buckets)
        self._access = logging.getLogger(f"{service}.access")
        self._grants: dict[str, str] = {}
        self._warned: set[str] = set()
        self._sealed = False
        self._middleware = _GuardMiddleware(self)
        server.middleware.insert(0, self._middleware)

    # ---- registration --------------------------------------------------------------------------------------------

    def tool(self, grant: str, *, name: str | None = None, **kwargs: Any) -> Callable[[F], F]:
        """Decorator: register a read-only tool that needs `grant`. Takes what `FastMCP.tool` takes (`description`,
        `tags`, `output_schema`, `annotations`, ...) and returns the function unchanged, so it stays directly callable.

        `grant` must be one of the service's declared grants (ValueError otherwise, as `ServiceAuth.require`). The tool
        name (`name`, else the function's `__name__`) must match `[a-z][a-z0-9_]{0,62}` and be new to this guard.
        `readOnlyHint` is set to True; passing `annotations` that say False is a ValueError, never a silent override.
        Raises McpGuardError if called after `seal`: the safety check has already run, so a late tool is refused here
        instead of discovered in production."""
        if self._sealed:
            raise McpGuardError("guard is sealed: register every tool before seal()/http_app()")
        if grant not in self._declared:
            raise ValueError(f"{grant!r} is not one of this service's declared grants")
        annotations = _read_only_annotations(kwargs.pop("annotations", None))

        def register(fn: F) -> F:
            tool_name: str = name or str(getattr(fn, "__name__", ""))
            if not TOOL_NAME.fullmatch(tool_name):
                raise ValueError(f"tool name {tool_name!r} must match {TOOL_NAME.pattern}")
            if tool_name in self._grants:
                raise ValueError(f"tool {tool_name!r} is already registered with this guard")
            self._server.tool(fn, name=tool_name, annotations=annotations, **kwargs)
            self._grants[tool_name] = grant
            return fn

        return register

    # ---- startup -------------------------------------------------------------------------------------------------

    async def problems(self) -> list[str]:
        """Everything that makes the server unsafe to serve, one line each; empty means safe. `seal` raises on a
        non-empty result and `warden.testing.assert_mcp_guarded` fails on it. Read-only: it lists, never calls."""
        found: list[str] = []
        if not self._server.middleware or self._server.middleware[0] is not self._middleware:
            found.append("the warden guard is not the first middleware: move it back or add yours after it")
        for tool in await self._server.list_tools(run_middleware=False):
            found.extend(self._tool_problems(tool))
        for what, items in (
            ("resource", await self._server.list_resources(run_middleware=False)),
            ("resource template", await self._server.list_resource_templates(run_middleware=False)),
            ("prompt", await self._server.list_prompts(run_middleware=False)),
        ):
            found.extend(f"{what} {_label(i)!r} has no grant model: warden.mcp guards tools only" for i in items)
        return found

    def _tool_problems(self, tool: Tool) -> list[str]:
        found = []
        if not TOOL_NAME.fullmatch(tool.name):
            found.append(f"tool {tool.name!r}: name must match {TOOL_NAME.pattern}")
        if tool.name not in self._grants:
            found.append(f"tool {tool.name!r}: no warden grant (register it with guard.tool(<grant>))")
        if not _read_only(tool):
            found.append(f"tool {tool.name!r}: not annotated readOnlyHint=True (ADR-0019: every tool is read-only)")
        return found

    def seal(self) -> None:
        """Fail closed: raise McpGuardError listing every problem, or mark the guard sealed and zero-init the metrics.
        Call it last, or let `http_app` do it. Safe to call from sync code inside or outside a running event loop."""
        found = _run_sync(self.problems)
        if found:
            raise McpGuardError("; ".join(found))
        self._sealed = True
        if self._mcp_metrics is not None:
            self._mcp_metrics.seed_tools(sorted(self._grants))

    def http_app(self, path: str = "/mcp", *, stateless_http: bool = True, **kwargs: Any) -> Any:
        """Seal, then build the streamable-HTTP ASGI app (FastMCP's `http_app`). Stateless by default: the key is
        checked on every request anyway, and read-only tools have no session state to keep. Other keyword arguments go
        to FastMCP (`middleware=` is kept: the key gate goes first, yours after). SSE is not offered. The app's
        `lifespan` must run (pass `lifespan=` to the parent FastAPI)."""
        self.seal()
        extra = list(kwargs.pop("middleware", None) or [])
        return self._server.http_app(
            path=path,
            transport="http",
            stateless_http=stateless_http,
            middleware=[ASGIMiddleware(_BearerGate, guard=self), *extra],
            **kwargs,
        )

    # ---- request time (called by the middleware) -----------------------------------------------------------------

    def authenticate(self, call: _Call, request: Request | None) -> Principal:
        """The consumer behind this message, or a refusal (raised as an MCP error, recorded on `call`). Verifies once
        per HTTP request: the gate's result on `request.state` is reused by the middleware."""
        if request is not None and isinstance(known := getattr(request.state, STATE_KEY, None), Principal):
            return known
        values = request.headers.getlist("authorization") if request is not None else []
        token = bearer(values[0]) if len(values) == 1 else None  # two headers is ambiguous, so it is no credential
        if token is None:
            raise self._refuse(call, 401, "unauthorized", "missing")
        who = self._auth.authenticate(token)
        if who is None:
            raise self._refuse(call, 401, "unauthorized", "unknown")
        if request is not None:
            setattr(request.state, STATE_KEY, who)
            request.state.principal = who  # so an outer `install` access line names the consumer
        return who

    async def authorize(self, call: _Call, name: str) -> None:
        """Refuse unless `name` is a registered, still read-only tool and the consumer holds its grant."""
        grant = self._grants.get(name)
        call.tool, call.grant = (name, grant) if grant else (None, None)
        live = await self._server.get_tool(name)  # awaited for unknown names too, so the work (and timing) is the same
        read_only = _read_only(live)
        if grant is None or live is None:
            raise self._refuse(call, 404, "unknown_tool")
        if not read_only:
            logging.getLogger(__name__).error("tool %r is no longer annotated read-only; refusing the call", name)
            raise self._refuse(call, 403, "unguarded")
        if call.consumer is None or grant not in call.consumer.grants:
            raise self._refuse(call, 403, "forbidden", "forbidden")

    def visible(self, tools: Sequence[Tool], consumer: Principal | None) -> list[Tool]:
        """The tools this consumer may see: registered, read-only, granted. Unregistered ones are hidden and logged
        once, because they are a service bug (they can never be called)."""
        out = []
        for tool in tools:
            grant = self._grants.get(tool.name)
            if grant is None:
                self._warn_once(tool.name)
            elif consumer is not None and grant in consumer.grants and _read_only(tool):
                out.append(tool)
        return out

    def refuse_component(self) -> MCPError:
        call = _current.get()
        if call is not None:
            call.status, call.outcome = 403, "forbidden"
        return _deny(FORBIDDEN, "forbidden")

    def _warn_once(self, name: str) -> None:
        if name not in self._warned and len(self._warned) < 256:
            self._warned.add(name)
            logging.getLogger(__name__).warning("tool %r has no warden grant: hidden and uncallable", name[:64])

    def _refuse(self, call: _Call, status: int, outcome: str, reason: AuthFailure | None = None) -> MCPError:
        """Record why on the call (`on_message` logs and counts it), then hand back the error to raise."""
        call.status, call.outcome, call.failure = status, outcome, reason
        code = UNAUTHORIZED if status == 401 else FORBIDDEN  # unknown tool answers like forbidden: no name probing
        return _deny(code, "unauthorized" if status == 401 else "forbidden")

    def record(self, call: _Call, request: Request | None, seconds: float) -> None:
        """The access line and the metrics for one message, written once, whatever happened."""
        rid = _request_id(request)
        ctx = trace.parse(request.headers.getlist("traceparent")) if request is not None else None
        self._access.info(
            "request",
            extra={
                "request_id": rid,
                "trace_id": ctx.trace_id if ctx else None,
                "parent_span_id": ctx.parent_id if ctx else None,
                "consumer": call.consumer.name if call.consumer else "unknown",
                "method": "MCP",
                "route": call.method,
                "status": call.status,
                "outcome": call.outcome,
                "duration_ms": round(seconds * 1000, 3),
                "tool": call.tool,
                "grant": call.grant,
            },
        )
        if self._metrics is not None and call.failure:
            self._metrics.auth_failure(call.failure)
        if self._mcp_metrics is not None:
            self._mcp_metrics.observe(call.method, _tool_label(call), call.status, seconds)


def _deny(code: int, message: str) -> MCPError:
    return MCPError(code=code, message=message)


def _method_label(method: str | None) -> str:
    return method if method in MCP_METHODS else OTHER_METHOD


def _tool_label(call: _Call) -> str:
    if call.method != "tools/call":
        return NO_TOOL
    return call.tool or UNKNOWN_TOOL


def _label(component: Any) -> str:
    return str(getattr(component, "name", None) or getattr(component, "uri", "?"))[:64]


def _http_request() -> Request | None:
    try:
        return get_http_request()
    except RuntimeError:  # stdio, in-memory, or a direct programmatic call: no request, so no key
        return None


def _request_id(request: Request | None) -> str:
    if request is None:
        return uuid.uuid4().hex
    known = getattr(request.state, "request_id", None)  # set by warden.fastapi.install when mounted under it
    if isinstance(known, str) and REQUEST_ID.fullmatch(known):
        return known
    rid = request.headers.get("x-request-id", "")
    return rid if REQUEST_ID.fullmatch(rid) else uuid.uuid4().hex


def _read_only_annotations(given: Any) -> mt.ToolAnnotations:
    """`given` (a dict, a ToolAnnotations or None) with readOnlyHint forced True. Saying False is the author's mistake,
    so it raises rather than being overridden."""
    base = mt.ToolAnnotations() if given is None else mt.ToolAnnotations.model_validate(given)
    if base.read_only_hint is False:
        raise ValueError("warden.mcp tools are read-only (ADR-0019): readOnlyHint cannot be False")
    return base.model_copy(update={"read_only_hint": True})
