"""warden.testing.assert_mcp_guarded: it passes on a guarded server and fails, with the reason, on each unsafe shape."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastmcp import FastMCP

from warden.fastapi import ServiceAuth
from warden.keys import digest
from warden.mcp import OPS_GRANT, OPS_TOOLS, McpGuard
from warden.testing import assert_mcp_guarded, assert_mcp_guarded_async

pytestmark = pytest.mark.anyio

TOKEN = "bdl_" + "A" * 43


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def parts(tmp_path: Path) -> tuple[FastMCP[Any], McpGuard]:
    f = tmp_path / "keys.json"
    f.write_text(json.dumps([{"name": "all", "sha256": digest(TOKEN), "grants": "*"}]))
    auth = ServiceAuth("bdl", {OPS_GRANT, "moderations:read"}, f)
    server: FastMCP[Any] = FastMCP("bowdler")
    return server, McpGuard(server, auth, service="bowdler")


def register_ops(guard: McpGuard) -> None:
    for name in OPS_TOOLS:
        guard.tool(OPS_GRANT, name=name)(lambda: {"ok": True})


def test_a_guarded_server_passes(parts: tuple[FastMCP[Any], McpGuard]) -> None:
    server, guard = parts
    register_ops(guard)
    assert_mcp_guarded(server, expected=OPS_TOOLS)


def test_it_never_runs_a_tool_body(parts: tuple[FastMCP[Any], McpGuard]) -> None:
    server, guard = parts
    ran: list[str] = []

    @guard.tool(OPS_GRANT)
    def health() -> str:
        ran.append("health")
        return "ok"

    assert_mcp_guarded(server)
    assert ran == []


def test_a_plain_fastmcp_server_has_no_guard() -> None:
    server: FastMCP[Any] = FastMCP("x")

    @server.tool(annotations={"readOnlyHint": True})
    def health() -> str:
        return "ok"

    with pytest.raises(AssertionError, match="no warden MCP guard"):
        assert_mcp_guarded(server)


def test_a_server_with_no_tools_fails_rather_than_passing_vacuously(parts: tuple[FastMCP[Any], McpGuard]) -> None:
    with pytest.raises(AssertionError, match="no tools"):
        assert_mcp_guarded(parts[0])


def test_a_tool_without_a_grant_fails(parts: tuple[FastMCP[Any], McpGuard]) -> None:
    server, guard = parts
    register_ops(guard)

    @server.tool(annotations={"readOnlyHint": True})
    def sneaky() -> str:
        return "x"

    with pytest.raises(AssertionError, match="tool 'sneaky': no warden grant"):
        assert_mcp_guarded(server)


def test_a_non_read_only_tool_fails(parts: tuple[FastMCP[Any], McpGuard]) -> None:
    server, guard = parts
    register_ops(guard)

    @server.tool(name="health", annotations={"readOnlyHint": False})
    def writer() -> str:
        return "x"

    with pytest.raises(AssertionError, match="tool 'health': not annotated readOnlyHint=True"):
        assert_mcp_guarded(server)


def test_a_missing_expected_tool_fails(parts: tuple[FastMCP[Any], McpGuard]) -> None:
    server, guard = parts
    guard.tool(OPS_GRANT, name="health")(lambda: "ok")
    with pytest.raises(AssertionError, match="expected tools missing: config_version, consumer_lag"):
        assert_mcp_guarded(server, expected=["health", "consumer_lag", "config_version"])


def test_a_resource_fails(parts: tuple[FastMCP[Any], McpGuard]) -> None:
    server, guard = parts
    register_ops(guard)

    @server.resource("data://x")
    def data() -> str:
        return "x"

    with pytest.raises(AssertionError, match="resource"):
        assert_mcp_guarded(server)


def test_findings_are_reported_together(parts: tuple[FastMCP[Any], McpGuard]) -> None:
    server, guard = parts
    guard.tool(OPS_GRANT, name="health")(lambda: "ok")

    @server.tool
    def forgotten() -> str:
        return "x"

    with pytest.raises(AssertionError) as e:
        assert_mcp_guarded(server, expected=["consumer_lag"])
    assert "forgotten" in str(e.value)
    assert "consumer_lag" in str(e.value)


def test_a_guard_that_is_no_longer_first_fails(parts: tuple[FastMCP[Any], McpGuard]) -> None:
    from fastmcp.server.middleware import Middleware  # noqa: PLC0415

    server, guard = parts
    register_ops(guard)
    server.middleware.insert(0, Middleware())
    with pytest.raises(AssertionError, match="not the first middleware"):
        assert_mcp_guarded(server)


async def test_the_async_twin_works_inside_a_loop_and_the_sync_one_says_so(
    parts: tuple[FastMCP[Any], McpGuard],
) -> None:
    server, guard = parts
    register_ops(guard)
    await assert_mcp_guarded_async(server, expected=OPS_TOOLS)
    with pytest.raises(AssertionError, match="running event loop"):
        assert_mcp_guarded(server)


def test_the_anonymous_probe_catches_a_guard_that_lets_a_call_through(
    parts: tuple[FastMCP[Any], McpGuard], monkeypatch: pytest.MonkeyPatch
) -> None:
    from warden.keys import Principal  # noqa: PLC0415

    server, guard = parts
    register_ops(guard)
    monkeypatch.setattr(guard, "authenticate", lambda call, request: Principal("anyone", frozenset({OPS_GRANT})))
    with pytest.raises(AssertionError, match=r"anonymous call to .*: the tool ran without a key"):
        assert_mcp_guarded(server)
