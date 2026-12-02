"""Test harness shared by every service that uses warden: a pytest plugin plus three plain functions.

Registered through the `pytest11` entry point, so it loads by itself wherever warden and pytest are installed; nothing
to add to a conftest. It is inert until a `debt.yaml` is collected, imports nothing from FastAPI at load, and needs no
extra: pytest is the consumer's own (pinning one here would only fight their pin).

* **Debt ratchet.** Every `debt.yaml` pytest collects (a service keeps it at `tests/debt.yaml`) becomes test items:
  `debt.yaml::_schema` plus one item per entry id. This replaces the byte-identical `tests/test_debt.py` that bowdler
  and mercator each carried; delete that file when adopting. The list is the services' record of known gaps against the
  testing standard, and the ratchet makes it shrink only. An entry needs `id`, `gap`, `owner`, `since`, `exit` and
  exactly one of `open_when` or `review_by`. `open_when` is a Python expression, evaluated with `ROOT` (the directory
  above the one holding debt.yaml) and `Path` in scope, that must stay true while the gap is real: when it turns false
  the entry fails with "delete it", so a fixed gap cannot linger. `review_by` is a date (`2026-11-30`, YAML date);
  past it the entry fails until it is fixed and deleted or re-reviewed with a new date. The expression is trusted
  repo content, evaluated with `eval` on purpose: it is the same file that is under code review as the tests.
  `check_debt(path)` runs the same checks as plain assertions for a service that wants them in its own test.
* **Docs check.** `check_docs(root, package, env_prefix, metrics)`: the README names every `<ENV_PREFIX>*` variable the
  source reads and every metric the service exports, and names no metric that does not exist.
* **Route guard.** `assert_routes_guarded(app, prefix, public)`: every route under the prefix depends on a warden
  `ServiceAuth.require(...)` guard. The same logic as `ServiceAuth.enforce`, usable from a test against a built app, so
  deleting the `enforce` call in app setup is not the only line of defence.
* **End-user routes.** `assert_user_routes_guarded(app, issuer=, acting_key=, plain_key=)` sends real requests to every
  route that declares `ServiceAuth.require_user` and checks the refusals (a key without `acts_for_users` is 403; no
  token, wrong issuer, wrong audience, expired, forged `HS256` and `alg: none` are 401) and that a good token is let
  through, against a `LocalIssuer`: a throwaway identity provider with a locally generated key and no network. Each
  route is probed in the header its own `require_user` reads (or `header=` for all), and a route built with `max_age_s`
  is also sent a stale token and one with no `iat`. Needs the `user` extra (and FastAPI's test client), imported only
  inside.
* **MCP guard.** `assert_mcp_guarded(server, expected=())` (and `assert_mcp_guarded_async`): the FastMCP server has a
  `warden.mcp.McpGuard`, every tool has a grant and a read-only annotation, no resource or prompt is registered, every
  `expected` tool exists, and an anonymous call to each tool is refused. Needs the `mcp` extra, imported only inside.
"""

from __future__ import annotations

import asyncio
import base64
import datetime as dt
import hashlib
import hmac
import json
import re
import time
from collections.abc import Iterable, Iterator
from pathlib import Path
from types import ModuleType
from typing import TYPE_CHECKING, Any

import pytest
import yaml

from warden.keys import USER_TOKEN_HEADER

if TYPE_CHECKING:
    from fastapi import FastAPI
    from fastmcp import FastMCP
    from prometheus_client import CollectorRegistry

    from warden.user import UserTokenVerifier

REQUIRED = frozenset({"id", "gap", "owner", "since", "exit"})


def _check(ok: object, message: str) -> None:
    """`assert` without pytest's introspection: modules loaded as plugins are assertion-rewritten, and the rewrite
    appends a dump of the operands that buries these one-line messages."""
    if not ok:
        raise AssertionError(message)


# ---- debt ratchet ------------------------------------------------------------------------------------------------


def load_debt(path: Path) -> list[Any]:
    """The entries of a debt.yaml. An empty file is an empty list; anything but a list is a schema failure later."""
    return yaml.safe_load(path.read_text(encoding="utf-8")) or []


def check_schema(items: object) -> None:
    """Every entry has the required fields and exactly one of `open_when` / `review_by`, and ids are unique."""
    if not isinstance(items, list):
        raise AssertionError(f"debt.yaml must be a list of entries, got {type(items).__name__}")
    for e in items:
        _check(isinstance(e, dict), f"debt entry must be a mapping, got {e!r}")
    ids = [e.get("id") for e in items]
    _check(len(ids) == len(set(ids)), "duplicate debt ids")
    for e in items:
        _check(set(e) >= REQUIRED, f"{e.get('id')}: missing {sorted(REQUIRED - set(e))}")
        _check(("open_when" in e) != ("review_by" in e), f"{e['id']}: exactly one of open_when / review_by")


def check_entry(entry: dict[str, Any], root: Path, today: dt.date | None = None) -> None:
    """Fail if the gap looks fixed (`open_when` false) or the review date has passed. `today` is for tests."""
    if "open_when" in entry:
        still_open = eval(entry["open_when"], {"ROOT": root, "Path": Path})  # noqa: S307 - repo-owned, reviewed content
        _check(still_open, f"{entry['id']} looks fixed: delete it from tests/debt.yaml")
        return
    review_by = entry["review_by"]
    _check(isinstance(review_by, dt.date), f"{entry['id']}: review_by must be a YAML date, got {review_by!r}")
    _check(
        (today or dt.date.today()) <= review_by,
        f"{entry['id']} is past its review date ({review_by}): fix it, or re-review and set a new date",
    )


def check_debt(path: Path) -> None:
    """The whole ratchet on one file, as assertions: schema first, then every entry. `ROOT` is `path.parent.parent`."""
    items = load_debt(path)
    check_schema(items)
    for entry in items:
        check_entry(entry, path.parent.parent)


class DebtFile(pytest.File):
    def collect(self) -> Iterator[pytest.Item]:
        items = load_debt(self.path)
        root = self.path.parent.parent
        yield DebtItem.from_parent(self, name="_schema", items=items, entry=None, root=root)
        for n, entry in enumerate(items):
            if isinstance(entry, dict):  # a non-mapping entry is _schema's failure to report
                name = str(entry.get("id", f"entry-{n}"))
                yield DebtItem.from_parent(self, name=name, items=items, entry=entry, root=root)


class DebtItem(pytest.Item):
    def __init__(self, *, items: list[Any], entry: dict[str, Any] | None, root: Path, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.items, self.entry, self.root = items, entry, root

    def runtest(self) -> None:
        if self.entry is None:
            check_schema(self.items)
        else:
            check_entry(self.entry, self.root)

    def repr_failure(self, excinfo: pytest.ExceptionInfo[BaseException], style: Any = None) -> str:
        # The assertion message is the whole story; a traceback into this module would bury it.
        return str(excinfo.value) if isinstance(excinfo.value, AssertionError) else str(super().repr_failure(excinfo))

    def reportinfo(self) -> tuple[Path, int, str]:
        return self.path, 0, f"debt: {self.name}"


def pytest_collect_file(file_path: Path, parent: pytest.Collector) -> DebtFile | None:
    return DebtFile.from_parent(parent, path=file_path) if file_path.name == "debt.yaml" else None


# ---- docs check --------------------------------------------------------------------------------------------------


def metric_families(source: ModuleType | CollectorRegistry) -> set[str]:
    """Family names (counters without `_total`) a service exports. Pass the service's CollectorRegistry after
    `install(..., registry=)` so warden's own series count too; a metrics module works as well (every collector object
    in its namespace, never a class), which is how 0.1.x tests did it."""
    if isinstance(source, ModuleType):
        return {
            fam.name
            for obj in vars(source).values()
            if hasattr(obj, "describe") and not isinstance(obj, type)
            for fam in obj.describe()
        }
    return {fam.name for fam in source.collect()}


def undocumented_env_vars(root: Path, package: str, env_prefix: str, readme: str) -> set[str]:
    """`<env_prefix>*` names the source under `src/<package>` mentions that the README does not show in backticks."""
    source = "\n".join(p.read_text() for p in (root / "src" / package).rglob("*.py"))
    read = set(re.findall(rf"\b{re.escape(env_prefix)}[A-Z_]+\b", source))
    assert read, f"src reads no {env_prefix} variables?"
    return {v for v in read if f"`{v}`" not in readme}


def undocumented_metrics(families: Iterable[str], readme: str) -> set[str]:
    """Exported families the README does not name (`name`, `name_total` or `name_info`, then a backtick or `{`)."""
    return {f for f in families if not re.search(rf"`{f}(_total|_info)?[`{{]", readme)}


def phantom_metrics(families: set[str], package: str, readme: str) -> set[str]:
    """`<package>_*` names the README shows that no exported family has (after dropping `_total` / `_info`)."""
    named = set(re.findall(rf"`({re.escape(package)}_[a-z_]+)[`{{]", readme))
    return {n for n in named if re.sub(r"_(total|info)$", "", n) not in families}


def check_docs(root: Path, package: str, env_prefix: str, metrics: ModuleType | CollectorRegistry) -> None:
    """The README (at `root/README.md`) documents every `env_prefix` variable the source reads and every exported
    metric, and documents no `<package>_*` metric that does not exist. All three findings are reported together."""
    readme = (root / "README.md").read_text(encoding="utf-8")
    families = metric_families(metrics)
    assert families, "the service exports no metrics?"
    problems = {
        "environment variables not in the README": undocumented_env_vars(root, package, env_prefix, readme),
        "metrics not in the README": undocumented_metrics(families, readme),
        "metrics in the README that are not exported": phantom_metrics(families, package, readme),
    }
    found = [f"{what}: {', '.join(sorted(names))}" for what, names in problems.items() if names]
    assert not found, "; ".join(found)


# ---- route guard -------------------------------------------------------------------------------------------------


def assert_routes_guarded(app: FastAPI, prefix: str = "/v1", public: Iterable[str] = ()) -> None:
    """Every route under `prefix` (every kind: mounts, plain Starlette routes and websockets count) depends on a
    `ServiceAuth.require(...)` guard, on the route, its router or the app, unless its path is in `public`. Fails with
    the list of `METHODS /path` that are open. Also fails if nothing lives under `prefix` (a typo would otherwise pass
    vacuously) or if a `public` entry matches no route. Call it on the built production app, not a fixture copy.
    A route that has only `ServiceAuth.require_user` and no `require(grant)` is open here: the user dependency says who
    the caller acts for, not what the caller may do. `assert_user_routes_guarded` checks the user dependency itself."""
    from warden.fastapi import is_warden_guard, unguarded_routes  # noqa: PLC0415 - keeps FastAPI out of plugin load
    from warden.routes import flatten_app, in_scope  # noqa: PLC0415

    try:
        leaves = flatten_app(app)
        found = any(in_scope(leaf, prefix) for leaf in leaves)
        unguarded = unguarded_routes(app, prefix, public, is_warden_guard) if found else []
    except RuntimeError as e:  # includes UnknownRouteError: an entry it can't classify is a failure, never a skip
        raise AssertionError(str(e)) from e
    _check(found, f"no routes under {prefix}")
    _check(not unguarded, f"routes under {prefix} without a warden dependency: {', '.join(unguarded)}")


# ---- end-user routes ---------------------------------------------------------------------------------------------

_B64 = base64.urlsafe_b64encode
_PLACEHOLDER = re.compile(r"\{[^}]+\}")
_HS_SECRET = b"a-shared-secret-an-attacker-could-guess-or-derive"


def _segment(obj: dict[str, Any]) -> bytes:
    return _B64(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=")


class LocalIssuer:
    """A throwaway identity provider for tests: an RSA key made here, tokens signed with it, its JWKS as bytes. Nothing
    touches the network. Needs the `user` extra.

        issuer = LocalIssuer()
        verifier = issuer.verifier("https://idp.test/", "my-audience")      # trusts exactly this issuer's key
        token = issuer.token(iss="https://idp.test/", aud="my-audience", sub="u-1", claims={"groups": ["ops"]})

    `token` can also make the bad tokens a verifier must refuse (`alg=`, `lifetime=` negative for an expired one,
    `iat=` for a token issued at a chosen time, `without_iat=True` for one with no issue time) and `forged_hs256` /
    `forged_none` build the two classic forgeries by hand, so the test does not depend on a library willing to produce
    them."""

    def __init__(self, kid: str = "local-key-1") -> None:
        from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: PLC0415

        self.kid = kid
        self._private = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def jwks(self) -> dict[str, Any]:
        from jwt.algorithms import RSAAlgorithm  # noqa: PLC0415

        jwk = json.loads(RSAAlgorithm.to_jwk(self._private.public_key()))
        return {"keys": [jwk | {"kid": self.kid, "use": "sig", "alg": "RS256"}]}

    def jwks_bytes(self) -> bytes:
        return json.dumps(self.jwks()).encode()

    def verifier(self, issuer: str, audience: str, **kwargs: Any) -> UserTokenVerifier:
        """A `UserTokenVerifier` for `issuer`/`audience` whose JWKS fetch returns this issuer's key, with no network."""
        from warden.user import UserTokenVerifier  # noqa: PLC0415

        return UserTokenVerifier(
            issuer, audience, "https://idp.invalid/jwks", fetch=lambda _url: self.jwks_bytes(), **kwargs
        )

    def token(
        self,
        *,
        iss: str,
        aud: str | list[str],
        sub: str = "user-1",
        lifetime: float = 300,
        alg: str = "RS256",
        kid: str | None = None,
        claims: dict[str, Any] | None = None,
        iat: float | None = None,
        without_iat: bool = False,
    ) -> str:
        """A signed token. `lifetime` is seconds until `exp` (negative: already expired), counted from now whatever
        `iat` is, so an old `iat` with the default lifetime is a token `exp` still allows. `iat` is the issue time in
        seconds since the epoch (an int or a float; default now); `without_iat` leaves the claim out; `claims` adds or
        overrides anything, including `iat` with a value that is not a number."""
        import jwt  # noqa: PLC0415

        now = int(time.time())
        body: dict[str, Any] = {"iss": iss, "aud": aud, "sub": sub, "exp": now + int(lifetime)}
        if not without_iat:
            body["iat"] = now if iat is None else iat
        return jwt.encode(body | (claims or {}), self._private, algorithm=alg, headers={"kid": kid or self.kid})

    def forged_hs256(self, *, iss: str, aud: str, kid: str | None = None) -> str:
        """An `HS256` token signed with a secret an attacker could know: what an algorithm-confusion attack sends."""
        now = int(time.time())
        head = _segment({"alg": "HS256", "typ": "JWT", "kid": kid or self.kid})
        body = _segment({"iss": iss, "aud": aud, "sub": "attacker", "iat": now, "exp": now + 300})
        mac = _B64(hmac.new(_HS_SECRET, head + b"." + body, hashlib.sha256).digest()).rstrip(b"=")
        return (head + b"." + body + b"." + mac).decode()

    def forged_none(self, *, iss: str, aud: str, kid: str | None = None) -> str:
        """An unsigned token with `alg: none`."""
        now = int(time.time())
        head = _segment({"alg": "none", "typ": "JWT", "kid": kid or self.kid})
        body = _segment({"iss": iss, "aud": aud, "sub": "attacker", "iat": now, "exp": now + 300})
        return (head + b"." + body + b".").decode()


def _user_guards(dependant: Any) -> list[tuple[Any, Any]]:
    """`(verifier, UserRoute or None)` for each distinct `require_user` dependency under `dependant` (one dependency
    reached by two paths counts once). A dependency built by hand with only `USER_GUARD_ATTR` has no settings: the
    defaults apply."""
    return list(_guards_by_call(dependant).values())


def _guards_by_call(dependant: Any) -> dict[Any, tuple[Any, Any]]:
    from warden.fastapi import USER_GUARD_ATTR, USER_ROUTE_ATTR  # noqa: PLC0415

    found: dict[Any, tuple[Any, Any]] = {}
    for d in dependant.dependencies:
        if (v := getattr(d.call, USER_GUARD_ATTR, None)) is not None:
            found.setdefault(d.call, (v, getattr(d.call, USER_ROUTE_ATTR, None)))
        for call, pair in _guards_by_call(d).items():
            found.setdefault(call, pair)
    return found


def _user_routes(app: FastAPI, prefix: str, public: Iterable[str]) -> list[tuple[Any, Any, Any]]:
    """`(FlatRoute, verifier, UserRoute or None)` for each route under `prefix`, not public, that declares a
    `require_user` dependency. A route that declares more than one distinct `require_user` is an error, not a guess:
    each has its own header and age limit, a good token would have to satisfy all of them, and probing one silently
    would leave the others unchecked."""
    from warden.routes import flatten_app, label  # noqa: PLC0415

    skip = set(public)
    out = []
    for route in flatten_app(app):  # included routers and mounts are seen through
        keep = route.path.startswith(prefix) and route.path not in skip and not skip.intersection(route.mounts)
        if keep and route.dependant is not None and (found := _user_guards(route.dependant)):
            _check(
                len(found) == 1,
                f"{label(route)} declares require_user {len(found)} times: assert_user_routes_guarded checks one "
                "user dependency per route, so give the route a single require_user or list it in `public` and test "
                "it yourself",
            )
            out.append((route, *found[0]))
    return out


class _Probe:
    """One route, called with a key and optionally a user token. Only the status matters."""

    def __init__(self, client: Any, method: str, path: str, header: str) -> None:
        self.client, self.method, self.path, self.header = client, method, path, header

    def status(self, key: str, token: str | None) -> int:
        headers = {"Authorization": f"Bearer {key}"} | ({self.header: token} if token is not None else {})
        code: int = self.client.request(self.method, self.path, headers=headers).status_code
        return code

    def findings(self, cases: list[tuple[str, str, str | None, int]], control: tuple[str, str]) -> list[str]:
        found = []
        for label, key, token, expected in cases:
            if (got := self.status(key, token)) != expected:
                found.append(f"{self.method} {self.path} with {label}: expected {expected}, got {got}")
        if self.status(*control) in (401, 403):
            found.append(
                f"{self.method} {self.path}: a good token from the test issuer was refused; "
                "build the app's verifier with issuer.verifier()"
            )
        return found


def assert_user_routes_guarded(
    app: FastAPI,
    *,
    issuer: LocalIssuer,
    acting_key: str,
    plain_key: str,
    prefix: str = "/v1",
    public: Iterable[str] = (),
    header: str | None = None,
) -> None:
    """Send real requests to every HTTP route under `prefix` that declares `ServiceAuth.require_user`, and fail, listing
    every finding together, unless the user check does its job on each:

    * `plain_key` (a key without `acts_for_users`) with a valid user token: 403;
    * `acting_key` with no token, a token for another issuer or audience, an expired one, an `HS256` forgery and an
      `alg: none` token: 401 each;
    * `acting_key` with a good token: neither 401 nor 403. This is the control that makes the refusals above mean
      something: if the app's verifier does not trust `issuer` (build it with `issuer.verifier(...)`), everything would
      be refused and the test would pass for the wrong reason, so this fails instead;
    * on a route built with `max_age_s`, `acting_key` with a token issued longer ago than that (`exp` still in the
      future) and one with no `iat`: 401 each.

    The token travels in each route's own `header` (what its `require_user` was built with, `X-User-Token` by default).
    Pass `header=` to force one name for every route instead (ValueError if it is not a valid user-token header).

    `acting_key` must hold every grant of the routes (`*`), and `plain_key` must be a valid key without
    `acts_for_users`; both are plaintext keys whose hashes are in the app's key map. Only refusals are asserted, so no
    handler body runs for them. Fails if no route under `prefix` declares the dependency (a typo would otherwise pass
    vacuously). `public` paths are skipped. Call it on the built production app."""
    from fastapi.testclient import TestClient  # noqa: PLC0415

    from warden.fastapi import check_user_header  # noqa: PLC0415

    forced = None if header is None else check_user_header(header)
    targets = _user_routes(app, prefix, public)
    _check(bool(targets), f"no routes under {prefix} declare ServiceAuth.require_user")
    client = TestClient(app, raise_server_exceptions=False)
    found: list[str] = []
    for route, verifier, options in targets:
        name = forced or (options.header if options is not None else USER_TOKEN_HEADER)
        iss, aud = verifier.issuer, verifier.audience
        good = issuer.token(iss=iss, aud=aud)
        cases: list[tuple[str, str, str | None, int]] = [
            ("a key without acts_for_users", plain_key, good, 403),
            ("no user token", acting_key, None, 401),
            ("another issuer", acting_key, issuer.token(iss=iss + "-other", aud=aud), 401),
            ("another audience", acting_key, issuer.token(iss=iss, aud=aud + "-other"), 401),
            ("an expired token", acting_key, issuer.token(iss=iss, aud=aud, lifetime=-3600), 401),
            ("an HS256 forgery", acting_key, issuer.forged_hs256(iss=iss, aud=aud), 401),
            ("alg none", acting_key, issuer.forged_none(iss=iss, aud=aud), 401),
        ]
        if options is not None and options.max_age_s is not None:
            stale = time.time() - options.max_age_s - 10
            cases += [
                ("a token older than max_age_s", acting_key, issuer.token(iss=iss, aud=aud, iat=stale), 401),
                ("a token with no iat", acting_key, issuer.token(iss=iss, aud=aud, without_iat=True), 401),
            ]
        path = _PLACEHOLDER.sub("x", route.path)
        for method in sorted(route.methods - {"HEAD", "OPTIONS"}):
            found += _Probe(client, method, path, name).findings(cases, (acting_key, good))
    _check(not found, "user routes are not guarded: " + "; ".join(found))


# ---- MCP guard ---------------------------------------------------------------------------------------------------


def assert_mcp_guarded(server: FastMCP[Any], expected: Iterable[str] = ()) -> None:
    """For a service's test suite, on the built production server (not a fixture copy), the MCP twin of
    `assert_routes_guarded`. Fails, listing every finding together, if:

    * the server has no `warden.mcp.McpGuard`, or it is not the first middleware;
    * the server has no tools (a typo or an empty import would otherwise pass vacuously);
    * a tool has no warden grant (it was registered on the server, not through `guard.tool`), a name outside
      `[a-z][a-z0-9_]{0,62}`, or no `readOnlyHint=True` annotation;
    * a resource, resource template or prompt is registered (there is no grant model for them);
    * a name in `expected` is not a tool on the server (pass `warden.mcp.OPS_TOOLS` for the six ops tools).

    Then, only if all of that holds, it calls every tool once with no credentials and fails unless each call is refused
    with `UNAUTHORIZED`: a tool that ran anonymously proves the guard is not in the path. Refused calls never reach the
    tool body. Call it from a plain test function; inside a running event loop use `assert_mcp_guarded_async`."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        asyncio.run(assert_mcp_guarded_async(server, expected))
        return
    raise AssertionError("assert_mcp_guarded was called inside a running event loop: await assert_mcp_guarded_async")


async def assert_mcp_guarded_async(server: FastMCP[Any], expected: Iterable[str] = ()) -> None:
    """`assert_mcp_guarded` for an async test."""
    from warden.mcp import UNAUTHORIZED, guard_of  # noqa: PLC0415 - keeps FastMCP out of plugin load

    guard = guard_of(server)
    _check(guard is not None, "the server has no warden MCP guard: build it with warden.mcp.McpGuard")
    assert guard is not None  # for the type checker; _check raised above
    names = [t.name for t in await server.list_tools(run_middleware=False)]
    found = [] if names else ["the server has no tools"]
    found += await guard.problems()
    if missing := sorted(set(expected) - set(names)):
        found.append(f"expected tools missing: {', '.join(missing)}")
    _check(not found, "MCP server is not guarded: " + "; ".join(found))
    for name in names:
        outcome = await _anonymous_call(server, name, UNAUTHORIZED)
        _check(outcome is None, f"anonymous call to {name!r}: {outcome}")


async def _anonymous_call(server: FastMCP[Any], name: str, refused_code: int) -> str | None:
    """None if the call was refused as unauthenticated, else what happened instead."""
    from mcp import MCPError  # noqa: PLC0415

    try:
        await server.call_tool(name, {})
    except MCPError as e:
        return None if e.code == refused_code else f"refused with code {e.code}, expected {refused_code}"
    except Exception as e:  # any other failure means the tool body was reached
        return f"the tool ran without a key and raised {type(e).__name__}"
    return "the tool ran without a key"
