# warden

Per-consumer API keys for internal services, one library for all of them: a grant model, a FastAPI dependency, a calling client, an optional end-user token check, and a CLI that manages a service's keys in a SOPS file and syncs them to Vault for External Secrets.

Apache-2.0. The defaults describe the layout Quorum Systems uses (`k8s/services/<service>` in Vault, a keys file in a platform repo); every one of them is a setting, so another organisation can depend on the library and keep its own layout. See Configuration.

## Model

* **Keys file**, the source of truth, a SOPS-encrypted YAML file kept wherever the operator keeps it. warden takes its path on the command line and has no opinion about the directory. It holds the service's declared `grants` and one entry per consumer: `name`, `token`, `grants`, `previous` during a rotation, and `acts_for_users` (optional, default false). Only `token` and `previous` are encrypted, so names, grants and flags read in diffs. That needs a creation rule in the repo's `.sops.yaml` that encrypts those two fields and sits **above** any broader rule for the same path (sops uses the first match). warden refuses to write if the rule that matches the file wouldn't encrypt them: it encrypts a probe to stdout and looks at the result.

  The Quorum platform repo keeps these files at `gitops/secrets/<group>/<service>/keys/service-keys.sops.yaml`. The `keys/` subdirectory matters there: Argo CD's `sops-decrypt` plugin outputs every `*.sops.yaml` at the top of an app's directory as a manifest, so a keys file beside a service's Secrets would put plaintext tokens in rendered manifests. Its rule, as an example of the shape:

  ```yaml
  - path_regex: ^gitops/secrets/.*/service-keys\.sops\.yaml$
    encrypted_regex: ^(token|previous)$
    age: <the platform recipients>
  ```
* **Grants** are `<resource>:<action>`: a lowercase plural noun, and an action from `read`, `create`, `update`, `delete`, `admin`, `reveal` (`moderations:create`, `locations:read`). An MCP tool is guarded by one of these same grants (see MCP). Each service declares the grants it checks, in code and in its keys file (`warden declare`). A key holds `*` (every declared grant) or a comma-separated list, and the CLI rejects grants the file doesn't declare. The service also refuses to start if its key map names a grant its code doesn't declare, so keep the two lists equal.
* **No action implies another.** Grants are matched exactly, so `admin` does not include `read`, and `reveal` is separate from both. Use `reveal` for the operation that returns a secret value which `read` only describes (`access:read` lists that a credential exists, `access:reveal` returns it). The one expansion is `*`, which stands for every grant the service declares, `reveal` included: a key that must not reveal holds an explicit list.
* **Tokens** are `<prefix>_` plus 256 random bits in base64url (`bdl_…`, `mct_…`).
* **Vault** (KV v2, mount `secret`, under `k8s/services/{service}` unless you set another template):
  * `<root>/keys`: `{"keys.json": …}`, name, SHA-256 and grants per key (and `acts_for_users` when true). The service's ExternalSecret mounts it. Hashes only.
  * `<root>/consumers/<name>`: `{"token": …}`. That consumer's ExternalSecret reads only its own.

  `<root>` is the path template with the service name filled in. The default, `k8s/services/<service>`, is what warden has always written, and the plan it produces is byte-for-byte the same as 0.3 when you set nothing.

## Configuration

The CLI reads four settings. Each has a flag, an environment variable, a key in an optional `warden.toml`, and a default that preserves 0.3 behaviour exactly.

| Setting | Flag | Environment variable | `warden.toml` key | Default |
| --- | --- | --- | --- | --- |
| Vault path template | `--vault-path-template` | `WARDEN_VAULT_PATH_TEMPLATE` | `vault_path_template` | `k8s/services/{service}` |
| Vault KV v2 mount | `--mount` | `WARDEN_VAULT_MOUNT` | `vault_mount` | `secret` |
| SOPS path regex | `--sops-path-regex` | `WARDEN_SOPS_PATH_REGEX` | `sops_path_regex` | none (no path check) |
| SOPS encrypted fields | `--sops-encrypted-fields` | `WARDEN_SOPS_ENCRYPTED_FIELDS` | `sops_encrypted_fields` | `token,previous` |

* **Precedence**, highest first: flag, environment variable, `warden.toml`, default. The file is `warden.toml` in the working directory, or the path given with `--config` (which must exist). Without `--config`, a missing `warden.toml` is simply absent. An environment variable that is set but empty counts as unset.
* **Strict.** An unknown key in the file, a value of the wrong type, invalid TOML or an invalid value stops the command with a message naming the setting and where it came from. Nothing falls back silently. A command that needs no setting (`list`, `declare`, `revoke`) never reads the config, so a broken file does not block it.
* **`vault_path_template`** has `{service}` as its only placeholder and it must appear exactly once. Each `/`-separated segment may use only letters, digits, `_`, `.` and `-`, and may not start with `-` or `.`: a leading `-` would be read by the `vault` CLI as a flag (`-mount=evil/{service}`). Also refused: any other brace, `..`, a leading or trailing `/`, an empty segment, whitespace, `?`, `#`. `teams/ops/{service}/api` and `{service}` are valid. Every `vault` call also puts `--` before its path, so a path can never be read as a flag whatever it holds.
* **`vault_mount`** is the KV v2 mount (nested mounts like `team/secret` are fine), with the same segment rules, checked again when the Vault client is built.
* **A hostile working directory.** `warden.toml` is read from the current directory without being asked, so a directory you don't control can change where `warden sync` writes. `warden sync` prints the effective mount and template (never a secret) and the config file in use to stderr before it does anything, and `--no-config` ignores the file (`--config` and `--no-config` together are an error). Run sync with `--no-config`, or with the settings on the command line, in a checkout you don't trust.
* **`sops_path_regex`**, when set, must match (`re.search`, POSIX separators) the keys file's path as you typed it, before warden writes anything. The rule that encrypts the file lives in your `.sops.yaml`, which warden never reads; this setting is a guard against writing a keys file outside the layout your `.sops.yaml` covers. Example: `^gitops/secrets/.*/service-keys\.sops\.yaml$`.
* **`sops_encrypted_fields`** is what the matching `.sops.yaml` rule must come out encrypting: `token` and `previous` by default. It may be `token` alone (for a rule that encrypts only `token`) and may not drop `token` or name any other field.

```toml
# warden.toml, every key optional
vault_path_template = "teams/ops/{service}/api"
vault_mount = "kv"
sops_path_regex = '^secrets/.*/service-keys\.sops\.yaml$'
sops_encrypted_fields = ["token", "previous"]
```

On the service side, key reload has its own knob, `reload_interval` (see Rotation and reload), passed to `ServiceAuth`; end-user tokens are configured on the `UserTokenVerifier` (see End-user context).

## CLI

```bash
warden init    <file> --service bowdler --prefix bdl --grants moderations:create
warden declare <file> --grants moderations:create,moderations:read
warden issue   <file> marked-words --grants '*'
warden issue   <file> marked-words --grants '*' --rotate   # old token stays accepted as `previous`
warden issue   <file> web-api --grants moderations:read --acts-for-users   # may forward an end user's token
warden retire  <file> marked-words                          # once the consumer runs the new token
warden grants  <file> marked-words --grants moderations:create [--acts-for-users | --no-acts-for-users]
warden revoke  <file> marked-words
warden list    <file> [--show]
warden sync    <file> [--apply] [--prune] [--mount kv] [--vault-path-template 'teams/{service}']
```

`<file>` is wherever you keep the keys file; the settings flags in Configuration apply (`--config` on every command that uses one). `init` creates an empty file, so the `acts_for_users` flag is offered where the consumers are made: `issue` and `grants`. Omitting the flag keeps what a consumer has (false for a new one), including across `--rotate` and `retire`; `--acts-for-users` and `--no-acts-for-users` set it. `list` adds a `USERS` column once any key has the flag, so its output is unchanged for files that don't use it. The flag is written only when true, so a file that never uses it is byte-identical to a 0.3 file, and `sync` puts `acts_for_users` in the hash map only for those keys.

Every edit goes through `sops set`/`unset` with values on stdin. Nothing is written decrypted and tokens never reach argv. `list` masks tokens unless you pass `--show`. `sync` prints a plan of paths only and writes nothing without `--apply`. It writes the service's hash map before consumer tokens, so a service never rejects a token its consumer already has, and `--prune` deletes consumers no longer in the file. It needs `VAULT_ADDR` and a `vault login` session. A Vault error (403, bad token, unreachable) fails the command; only a genuinely missing path reads as empty. Revoking the last key leaves an empty map: the service starts and answers 401 to everyone.

## The service standard

One library for both ends of every internal call. Install the extra for the side you are:

* `warden[server]`: a FastAPI service. `ServiceAuth`, `install`, `enforce`, and the HTTP/auth metrics (adds `prometheus-client`).
* `warden[client]`: anything that calls a Quorum service. `WardenAuth` for httpx. It never pulls in FastAPI.
* `warden[mcp]`: a service that exposes a FastMCP server. `warden.mcp.McpGuard` puts it behind the same keys and grants (adds `fastmcp`). A service uses it next to `warden[server]`, which provides `ServiceAuth`.
* `warden[user]`: a service that acts for signed-in end users. `warden.user.UserTokenVerifier` checks the user's OIDC token (adds `pyjwt[crypto]`, which brings `cryptography`; nothing else, and not FastAPI). A service uses it next to `warden[server]`: `ServiceAuth.require_user` is the FastAPI dependency. Without the extra, `import warden.user` raises an `ImportError` that names it.
* The bare package: grants, keys, trace context, and the `warden` CLI (needs `sops` and `vault` on PATH).

### Server

```python
from warden.fastapi import ServiceAuth, install
from warden.keys import Principal

auth = ServiceAuth(prefix="bdl", grants={"moderations:create"}, keys_file=Path(os.environ["BOWDLER_API_KEYS_FILE"]))
metrics = install(app, service="bowdler", registry=REGISTRY)  # registry is optional; omit it for no metrics


@app.post("/v1/moderations")
def moderate(req: ModerationRequest, who: Annotated[Principal, Depends(auth.require("moderations:create"))]): ...


# A whole router: APIRouter(prefix="/v1/admin", dependencies=[Depends(auth.require("moderations:admin"))])

auth.enforce(app, prefix="/v1")  # last, after every route: refuses to start if a /v1 route has no warden dependency
metrics.watch_keys(auth)  # optional: count key-map reloads (see Rotation and reload)
metrics.seed_routes(app, prefix="/v1")  # zero-init the per-route request series (see Metrics)
```

* **`ServiceAuth(prefix, grants, keys_file, *, reload_interval=5.0)`** reads the key map at construction (a bad one fails startup) and then reloads it when the file changes: see Rotation and reload. `reload_interval` is in seconds; 0 turns reload off.
* **Auth runs at FastAPI's dependency stage**, per route or per router, so the grant shows in OpenAPI and tests can override it. A missing, malformed or unknown key is a 401 with `detail="unauthorized"`. A known key without the grant is a 403 with `detail="forbidden"`. The service's exception handler shapes the body.
* **`install(app, service=...)`** adds one middleware. It takes `X-Request-Id` (1 to 128 of `[A-Za-z0-9_-]`) or generates one and echoes it back. It reads the caller's W3C `traceparent` into `warden.trace.current`; an invalid header is ignored, never repaired. It writes one INFO line per request on logger `<service>.access`: `request_id`, `trace_id`, `parent_span_id`, `consumer` (the key's name, or `unknown`), `method`, `route` (the template, never the raw path or query), `status`, `outcome`, `duration_ms`. A request that carried a verified end-user token also gets `user` (the token's `sub`, never the token) as the last field; a line without a user has no `user` key at all, so the existing fields, names and order are unchanged. A handler can set `request.state.outcome` to a short bounded word. `/healthz`, `/readyz`, `/livez` and `/metrics` aren't logged.
* **The access line never fails a request.** `request.state.user` may hold a `warden.user.User`, any object with a string `sub`, or a plain string (taken as the subject); anything else, an empty string or a `sub` that raises adds no `user` field. If gathering the fields raises, or a handler's `emit` or a filter on the access logger lets an exception escape, the request is served as it would have been and warden logs one WARNING per kind of failure on logger `warden.fastapi` (the stage and the exception type, never request data). A formatter error inside a standard-library handler never reaches warden: `logging` swallows it (`Handler.handleError` prints the traceback to stderr), the request is unaffected and warden logs nothing. The logged `user` is at most 256 characters: a longer subject is cut to 255 and ends in `…`, and control characters in what is kept are escaped as before. Up to 0.4.0 a service that put a plain string on `request.state.user` answered 500 to every person-token request.
* **`enforce`** is default-deny over every kind of route under the prefix: a mount, a plain Starlette route or a websocket without a warden dependency fails startup too. Name deliberately open paths with `public=["/v1/status"]`; an entry that matches no route is an error. Routes registered after `enforce` aren't checked, so call it last.
* **`enforce` sees through included routers and mounts.** FastAPI 0.16x keeps `include_router` un-expanded: `app.routes` holds one opaque entry per included router, with no path and no dependencies, so a check that reads `route.path` off `app.routes` never looks inside it. warden 0.3.0 and earlier did exactly that, and `enforce` and `assert_routes_guarded` **passed with an unguarded route inside an included router**. Since 0.4.0 every walk over the routes (`enforce`, `assert_routes_guarded`, `assert_user_routes_guarded`, `metrics.seed_routes`) goes through one helper, `warden.routes.flatten_app`. It returns each reachable route with its full public path (every `include_router` prefix, every `APIRouter` prefix and every mount joined), its methods, and the dependencies FastAPI will actually run: the endpoint's own plus those of `APIRouter(dependencies=[...])` and `include_router(dependencies=[...])` at every level and the app's `dependencies`. A guard supplied only by a router or by the include therefore counts, and an unguarded route is reported by its full path (`GET /v1/a/b/x`). The same router included twice is checked under both prefixes. `public` takes a route's full path (every method of it), `"GET /v1/status"` to exempt only that method (HEAD comes with GET), or the path of a mount or frontend to exempt everything inside it. An entry that names no route, or a method the route doesn't have, is an error.
* **A `Mount`** whose app can list its routes (a mounted FastAPI or Starlette app) is walked with the mount path as prefix, and each route inside is judged; one whose app can't (a raw ASGI app, a static-files app, an empty router) is listed as `Mount /path` and counts as unguarded unless it is in `public`.
* **Frontend routes** (`app.frontend(...)` and `router.frontend(...)`, FastAPI 0.165) are kept in a separate low-priority list that never appears in `app.routes`, and they serve files for everything under their path when no normal route matched. They take the dependencies of their router, include and app, so `include_router(dependencies=[...])` or `APIRouter(dependencies=[...])` guards them. The checker reads that list (`_iter_low_priority_routes`, a private FastAPI method, isolated in `warden.routes._low_priority` and feature-detected) and treats each one as an opaque catch-all leaf, `Frontend /v1/ui`, that needs a guard or a `public` entry. A FastAPI that has `frontend()` but no way to list its frontend routes fails closed.
* **Routes outside the prefix that can still match inside it** are in scope: a catch-all (`/{rest:path}`), a templated first segment (`/{ver}/admin`, `/v{n}/x`), an opaque mount at `/` or `""` (name it `public=["/"]`) and a root frontend. Plain routes that cannot match the prefix (`/`, `/health`, `/items/{id}`) are not. So a service with a single-page-app mount at `/` now has to list `/` in `public`, on purpose.
* **`dependency_overrides`.** A route whose guard appears in `app.dependency_overrides` (or the mounted app's own) is a finding, `GET /v1/o (its guard is replaced in dependency_overrides)`, not a pass: the override replaces the check at request time.
* **Hidden-route mechanisms the checker knows** (an audit list): included routers (any depth, the same router twice), mounts (walked, or an opaque catch-all leaf), frontend/low-priority routes, and routes outside the prefix that overlap it. Anything else fails closed:
* **What fails closed.** An entry in `app.routes` that is neither a recognised route (`APIRoute`, Starlette `Route`, `WebSocketRoute`, `APIWebSocketRoute`) nor a recognised container (a mount, an included router) makes `enforce` raise `UnknownRouteError` (a `RuntimeError`) and `assert_routes_guarded` fail, naming the type; it is never skipped. That covers whatever a future FastAPI adds, and a `Host` route today. An entry anywhere in the app counts, including outside the prefix and inside a mounted app.
* **FastAPI versions.** `flatten_app` uses the public `fastapi.routing.iter_route_contexts` where it exists (the releases that keep includes un-expanded) and uses `app.routes` as is where it doesn't (earlier releases copy included routes in). Tested on 0.165.0 (the locked version), 0.162.0 (the lowest the `server` extra allows) and 0.115.14 (the copy-at-include layout, outside the declared range). Not tested: releases between 0.115.14 and 0.162.0, and anything newer than 0.165.0. The private reads are all in `warden/routes.py`: `effective_route_path` reads the effective route FastAPI stores in the ASGI scope, so the access line's `route` and the metrics' `route` label are the full path, not the router-relative one; `_low_priority` lists frontend routes (FastAPI's `_iter_low_priority_routes`); `_mounted_app` finds the app inside a mount (Starlette's `_base_app`). See Route introspection below for what is public.
* **Check an existing service.** If you run warden 0.3.0 or earlier with FastAPI 0.16x and use `include_router`, assume a route inside an included router was never checked. Upgrade and run `assert_routes_guarded(app, prefix="/v1", public=[...])` against the built app (the production one, not a fixture copy): it now names every unguarded route, and a service that passed before may fail now, for routes it never had checked (included routers, frontends, catch-alls, overridden guards). That is the point: read each finding, then fix the route or list it in `public` on purpose. Fix the route (add `auth.require(...)` on the endpoint, the router or the include) or list it in `public` on purpose.
* **Streaming responses:** the access line is written when the response headers are ready, so for a streamed body `duration_ms` is time to first byte, and an error mid-stream still logs the status already sent. Fix before a streaming service adopts it (a plain ASGI middleware).

### Route introspection (`warden.routes`)

Public API under semantic versioning, from 0.5.0: `flatten_app(app) -> list[FlatRoute]`, `FlatRoute` and `UnknownRouteError` (they are the whole of `warden.routes.__all__`). `warden.routes` needs the `server` extra.

`flatten_app` returns one `FlatRoute` per reachable leaf of the app: included routers expanded (every `include_router` and `APIRouter` prefix joined), mounted apps walked, `app.frontend()` routes included, and the dependencies of every enclosing router, include and the app applied. It raises `UnknownRouteError` (a `RuntimeError`) for an entry it can't classify; it never returns a partial list.

| `FlatRoute` field | Type | Meaning |
| --- | --- | --- |
| `path` | `str` | the full public path, all prefixes and mounts joined. A mount is its mount path (`/` for the root mount), a frontend its path under its prefix |
| `methods` | `frozenset[str]` | the methods the route declares (`@app.get` is `{"GET"}`; a plain Starlette `Route` also has `HEAD`). Empty for a websocket or a mount; a frontend is `{"GET", "HEAD"}` |
| `kind` | `str` | the route class name. Only `"Mount"` and `"Frontend"` are promised values; anything else is informational |
| `mounts` | `tuple[str, ...]` | the full paths of the enclosing mounts, outermost first |
| `is_mount` | `bool` | this entry is a `Mount` |
| `has_children` | `bool` | a mount whose routes are listed (they are separate entries); false for a leaf and for an opaque mount |
| `catch_all` | `bool` | serves its path and everything below it (a mount, a frontend) |
| `dependency_calls()` | `tuple[Callable, ...]` | the `Depends(...)` callables FastAPI runs for the route, at every depth, each once, in the order met. The declared callables, not their `dependency_overrides` |

`FlatRoute` is a frozen dataclass and its field order is part of the contract (positional construction keeps working). It also has `dependant` (FastAPI's own object) and `overrides` (the app's `dependency_overrides`): they exist because warden's guard checks read them, but they are **not** covered by the contract and may change in any release; use `dependency_calls()` instead. Everything else in `warden.routes` (`flatten_routes`, `effective_route_path`, `in_scope`, `label`, the constants) is internal.

* **Depend on `assert_routes_guarded`, not on `FlatRoute`, to check that routes are guarded.** The check is policy (what counts as a guard, `public`, which routes are in scope, overridden guards) and `FlatRoute` carries only facts. Re-implementing it on `flatten_app` means owning every one of those decisions.
* **What can change under you.** `routes.py` reads FastAPI and Starlette internals in three places: `effective_route_path`, `_low_priority` and `_mounted_app` (above). A FastAPI upgrade can therefore change *what is reported* (a new route kind, a different layout for frontends), and warden can only follow in a release. The contract that does not change is failing closed: anything unrecognised raises `UnknownRouteError` instead of being skipped. Run your suite against a new FastAPI before you take it.

### Metrics

`install(app, service, unlogged=UNLOGGED, registry=None, buckets=DEFAULT_BUCKETS)` records three series when you pass a prometheus_client `CollectorRegistry` (the service's own, the one it serves on `/metrics`). With `registry=None` nothing is imported, registered or recorded, exactly as in 0.1.x. All names are prefixed with `service`; the service's own domain metrics stay as they are.

| Series | Labels | Counts |
| --- | --- | --- |
| `<service>_http_requests_total` | `method`, `route`, `code` | every request except the `unlogged` paths (`/healthz`, `/readyz`, `/livez`, `/metrics`) |
| `<service>_http_request_duration_seconds` | `route` | wall time through the whole stack, same exclusions; default buckets 5 ms to 10 s |
| `<service>_auth_failures_total` | `reason` | `missing` (no bearer credential), `unknown` (no key matches), `forbidden` (key lacks the grant); with end-user tokens also `user_token` (the user's token is missing or refused) and `user_context` (the key may not act for users) |

* **Key-reload series.** `metrics.watch_keys(auth)` adds `<service>_key_reloads_total{result}` with `result` `reloaded`, `failed` (a changed file did not parse or validate: the old map stays) or `unreadable` (it could not be read, or is missing: retried every interval), all created at 0. A service that doesn't call it exports nothing extra. Alert on `increase(<service>_key_reloads_total{result=~"failed|unreadable"}[15m]) > 0`.
* **Labels to know.** `route` is the matched route's full template. A route inside a *mounted app* is labelled with the inner path (`/z` for `/v1/sub/z`), and a `StaticFiles` mount or a frontend answering 200 is labelled `unmatched`: nothing in the matched scope names them. The series are bounded either way.
* **User reasons.** `user_token` and `user_context` are created on first use, so a service without end-user tokens exports exactly the three series it always did. `metrics.seed_user_reasons()` creates both at 0 for a service that uses them.
* **MCP series.** With `McpGuard` (see MCP below) two more series join these, `<service>_mcp_requests_total` and `<service>_mcp_request_duration_seconds`; a service without MCP exports exactly the three above.
* **Counted in the middleware, not in handlers.** A 413 from a body-size limit or a handler's `raise`, a 404, and an unhandled exception (counted as `500`) all land in `http_requests_total`, which per-handler counting can't see. The access line and the metrics are written in the same `finally`.
* **`route` is bounded.** It is the matched route's full template (`/v1/moderations`, `/v1/m/{item}`, with the prefixes of the routers it was included through), or the literal `unmatched` when nothing matched, so probing `/wp-admin/x.php` adds no series. `code` is the numeric status as a string.
* **Zero-init.** A Prometheus counter does not exist until its first increment, so `rate()` over a series that never fired returns nothing, `increase()` drops the first event after a restart, and `absent()` alerts fire on a healthy service. `auth_failures_total` is created at 0 for its three reasons at install. `metrics.seed_routes(app, prefix="/v1", codes=("200",))` does the same for `(method, route, code)` of every HTTP route under the prefix (pass `("201",)` for a create route, or several); call it after the routes are registered, next to `enforce`. Other codes (4xx, 5xx) are not knowable up front and appear on first use, so alert on error ratios, never on `absent()` of a rare code.
* **Auth failures are read off the request**: `ServiceAuth` notes the reason on `request.state` and the middleware counts it, so there is nothing to wire between the two. It covers HTTP routes only: a websocket never passes through the middleware.
* **Adopting**: pass a registry that does not already hold these names. `install` raises `ValueError` on a duplicate, so a service's own `<service>_auth_failures_total` must be deleted first. `_created` series are a process-wide switch (`prometheus_client.disable_created_metrics()`) that warden leaves to the service.

### MCP

Locard ADR-0019 gives every service a read-only MCP surface. `warden.mcp` guards a FastMCP server with the service's own keys and grants: the key is the one `warden issue` hands out, checked by the same key map, and every tool needs a grant. Install `warden[mcp]`.

```python
from fastmcp import FastMCP
from warden.mcp import OPS_GRANT, McpGuard

auth = ServiceAuth(
    prefix="bdl", grants={"moderations:read", OPS_GRANT}, keys_file=Path(os.environ["BOWDLER_API_KEYS_FILE"])
)
metrics = install(app, service="bowdler", registry=REGISTRY)

mcp = FastMCP("bowdler")
guard = McpGuard(mcp, auth, service="bowdler", metrics=metrics)  # metrics is optional, as for install


@guard.tool("moderations:read")  # a domain tool: the grant of the resource it reads
def get_moderation(moderation_id: str) -> dict[str, Any]:
    """Fetch one moderation by id. Read-only."""


@guard.tool(OPS_GRANT)  # the six ops tools share one grant
def health() -> dict[str, Any]: ...


mcp_app = guard.http_app()  # seals first: raises McpGuardError if anything is unguarded
app = FastAPI(lifespan=mcp_app.lifespan)  # FastMCP's streamable HTTP needs its lifespan to run
app.mount("/ai", mcp_app)  # the endpoint is /ai/mcp; outside /v1, so `enforce` has nothing to say about it
```

* **Grant names.** The grant grammar is `<resource>:<action>`, so `mcp:ops.health` is not a grant. An MCP tool is guarded by an ordinary grant: `OPS_GRANT` (`mcp-ops:read`) for the six ops tools in `OPS_TOOLS` (`health`, `consumer_lag`, `dead_letter_depth`, `recent_errors`, `config_version`, `last_deploy`), and for a domain tool the grant of the resource it reads (`moderations:read`). A key that may read moderations over HTTP may read them over MCP, `warden grants` and the keys file need no new concept, and several tools can share a grant. Declare the grants in the service's code and keys file as for any other (`warden declare`). One grant per tool, finer than that, would need a grammar change (a contract change under ADR-0020), so it is not done.
* **Identity.** Every JSON-RPC message carries `Authorization: Bearer <key>` on its HTTP request; the key is verified on every request, never once per session. A missing, malformed, duplicated or unknown key is refused before anything runs, for `initialize` and `tools/list` as much as for `tools/call`, so an anonymous caller learns nothing. `guard.http_app()` answers HTTP 401 with `WWW-Authenticate: Bearer` and a JSON-RPC error body; the middleware inside FastMCP makes the same check for any other way in. stdio and the in-memory transport carry no key and are refused: use the HTTP transport.
* **Read-only.** `guard.tool` sets `readOnlyHint=True` and raises on `False`. `seal` and every call check it again, so a tool replaced by a non-read-only one is refused, not run.
* **Tools only.** Resources and prompts have no grant model: registering one fails `seal`, and reads are refused.
* **Startup fails closed.** `guard.seal()` (called by `http_app`) raises `McpGuardError` listing every problem: a tool registered straight on the server instead of through `guard.tool`, a tool without `readOnlyHint=True`, a name outside `[a-z][a-z0-9_]{0,62}`, a resource or prompt, or the guard no longer first in the middleware chain. A tool added after the seal (directly on the server) is hidden and uncallable, and logged once as a service bug; `guard.tool` itself refuses after the seal. Tools are enumerated through the server's own listing, which includes servers mounted on it, so a tool on a mounted server without a grant is found and refused at the seal (there is no equivalent of the HTTP included-router gap here).
* **`current_consumer()`** returns the caller (`Principal`: name and grants) inside a tool. The grant is already checked; use it to scope a query, never to authorise.

What a caller sees:

| Situation | HTTP | JSON-RPC error | access line `outcome` | `<service>_auth_failures_total` |
| --- | --- | --- | --- | --- |
| no key, malformed key, two `Authorization` headers | 401 (via `http_app`) | `-32010` `unauthorized` | `unauthorized` | `missing` |
| a well-formed key that matches no entry in the key map | 401 (via `http_app`) | `-32010` `unauthorized` | `unauthorized` | `unknown` |
| key lacks the tool's grant | 200 | `-32011` `forbidden` | `forbidden` | `forbidden` |
| tool name that does not exist (any spelling, case or Unicode variant) | 200 | `-32011` `forbidden` | `unknown_tool` | none |
| tool no longer read-only | 200 | `-32011` `forbidden` | `unguarded` | none |
| resource or prompt read | 200 | `-32011` `forbidden` | `forbidden` | none |
| arguments fail validation (after the grant check) | 200 | FastMCP's `isError` result | `invalid_input` | none |
| the tool raises | 200 | FastMCP's `isError` result | `error` | none |

An unknown tool and a tool the key lacks the grant for get the same answer on the wire, so a caller cannot probe which names exist; the log and the metrics tell them apart. `tools/list` shows only the tools the key may call.

* **Access line**, logger `<service>.access`, one per JSON-RPC message: the keys of the HTTP line (`request_id`, `trace_id`, `parent_span_id`, `consumer`, `method`, `route`, `status`, `outcome`, `duration_ms`) plus `tool` and `grant`. `method` is `MCP`, `route` the JSON-RPC method (`tools/call`, `tools/list`, ... or `other`), `status` the HTTP-style number from the table (200, 400, 401, 403, 404, 500). `tool` is the registered name, else null; the caller's raw tool name, arguments and key never reach a log line or a metric label. Mounted under an app that ran `install`, the outer `POST /ai/mcp` line is written too and names the consumer; add the path to `unlogged` to keep one line per request. `X-Request-Id` and `traceparent` are read as on HTTP.
* **Metrics**, when `metrics` (what `install(..., registry=)` returned) is given. Refusals count in the existing `<service>_auth_failures_total`, so one alert covers both surfaces. Two series are added next to the three above, and an HTTP-only service exports exactly what it did before:

| Series | Labels | Counts |
| --- | --- | --- |
| `<service>_mcp_requests_total` | `method`, `tool`, `code` | every JSON-RPC message the guard saw. `method` is the JSON-RPC method or `other`; `tool` the registered name for a `tools/call`, `unknown` for one naming no registered tool (or refused before the name is read), `none` for other methods; `code` the HTTP-style status |
| `<service>_mcp_request_duration_seconds` | `method`, `tool` | wall time through the guard and the tool |

`seal` zero-inits `tools/call` with code `200` for each registered tool. A service's README names both series for `check_docs`.

* **Calling it.** Any MCP client over streamable HTTP, with `Authorization: Bearer <key>`. fastmcp 4 builds on `httpx2`, not `httpx`, so `warden.client.WardenAuth` does not plug into `fastmcp.Client`; pass the header instead:

```python
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

async with Client(
    StreamableHttpTransport("http://bowdler.bowdler.svc:8080/ai/mcp", headers={"Authorization": f"Bearer {key}"})
) as c:
    print(await c.call_tool("health", {}))
```

* **Residual risk.** `readOnlyHint` is the tool author's declaration. A tool that writes anyway, or calls something that does, passes every check here: the guard narrows who may call it and makes the declaration mandatory and checkable, and keeping the body honest is code review. A tool that calls another tool through FastMCP (`ctx.fastmcp.call_tool`) is checked again against the same caller's grants, and logged as its own line. A tool registered under a guarded name by a direct `server.tool(...)` after the seal keeps that name's grant but is refused unless it is read-only; do not do that. Only streamable HTTP is supported (`guard.http_app` takes no `transport`); a service that builds an SSE app from the server itself still gets the middleware, but not the 401 gate.

### Testing

`warden.testing` is a pytest plugin, registered by entry point: it loads wherever warden and pytest are installed, needs no conftest line, and does nothing until a `debt.yaml` is collected. pytest itself is the service's own dependency.

```python
# tests/test_docs.py
from pathlib import Path
from warden.testing import check_docs
from bowdler.metrics import REGISTRY


def test_readme_matches_the_service() -> None:
    check_docs(Path(__file__).resolve().parent.parent, package="bowdler", env_prefix="BOWDLER_", metrics=REGISTRY)


# tests/test_auth.py
from warden.mcp import OPS_TOOLS
from warden.testing import assert_mcp_guarded, assert_routes_guarded


def test_every_v1_route_has_a_key_check(app) -> None:
    assert_routes_guarded(app, prefix="/v1", public=[])


def test_every_mcp_tool_has_a_grant_and_is_read_only(mcp_server) -> None:
    assert_mcp_guarded(mcp_server, expected=OPS_TOOLS)
```

* **Debt ratchet.** Keep the gaps against the testing standard in `tests/debt.yaml`; pytest collects it as `debt.yaml::_schema` plus one item per entry id, so there is no `test_debt.py` to copy. Each entry has `id`, `gap`, `owner`, `since`, `exit` and exactly one of `open_when` (a Python expression with `ROOT`, the directory above `tests/`, and `Path` in scope; the entry fails with "delete it" once it turns false) or `review_by` (a YAML date; the entry fails after it until fixed or re-reviewed). `check_debt(path)` runs the same checks inside a test of your own.
* **`check_docs(root, package, env_prefix, metrics)`**: the README (at `root/README.md`) names every `<env_prefix>*` variable under `src/<package>` in backticks, names every metric family (`name`, `name_total` or `name_info`, followed by a backtick or `{`), and names no `<package>_*` metric that isn't exported. `metrics` is a CollectorRegistry (pass it after `install`, so warden's series are checked too) or a module of collectors. Findings are reported together.
* **`assert_mcp_guarded(server, expected=())`** (and `assert_mcp_guarded_async` inside a running loop): the MCP twin, on the built server. It fails, listing everything found, if the server has no `McpGuard` or it is not first, has no tools, has a tool without a grant, a valid name or `readOnlyHint=True`, has a resource or prompt, or lacks a name in `expected` (pass `warden.mcp.OPS_TOOLS`). If all that holds it calls each tool once without a key and fails unless every call is refused as unauthenticated, so a tool that ran anonymously proves the guard is not in the path; a refused call never reaches the tool body. Needs the `mcp` extra; `warden.testing` imports FastMCP only inside it, so a service without the extra loads the plugin as before.
* **`assert_routes_guarded(app, prefix="/v1", public=())`**: the logic of `enforce`, for a test against the built app. Any warden guard satisfies it (a test has no `ServiceAuth` instance; `enforce` still checks against its own), and it fails if nothing lives under the prefix, a `public` entry matches no route, or `app.routes` holds an entry it can't classify. It sees through included routers and mounts like `enforce`. `require_user` is not a guard on its own (it says who the caller acts for, not what the caller may do), so a route needs `require(grant)` as well.
* **`assert_user_routes_guarded(app, issuer=, acting_key=, plain_key=, prefix="/v1", public=(), header=None)`**: for routes that use `ServiceAuth.require_user`. It sends real requests and fails, listing everything found, unless a key without `acts_for_users` is refused 403; no user token, another issuer, another audience, an expired token, an `HS256` forgery and `alg: none` are each refused 401; and a good token is let through (the control that makes the refusals mean something). A route built with `max_age_s` is also sent a token issued longer ago and one with no `iat` (401 each). The token is sent in each route's own header; `header=` forces one name for every route (`ValueError` if it is not a valid user-token header). Name a route in `public` to skip it, for instance one whose verifier is deliberately pointed at an unreachable provider. It fails if no route under the prefix declares the dependency. Needs the `user` extra and FastAPI's test client.
* **`LocalIssuer`**: a throwaway identity provider for tests, with an RSA key made locally and no network. `issuer.verifier(iss, aud)` gives a `UserTokenVerifier` that trusts exactly that key; `issuer.token(iss=, aud=, sub=, lifetime=, claims=, iat=, without_iat=)` signs tokens (negative `lifetime` for an expired one, `iat=` an epoch time for a token issued then, `without_iat=True` for none; `lifetime` counts from now whatever `iat` is); `forged_hs256` and `forged_none` build the two classic forgeries by hand. `acting_key` must hold every grant of the routes, and both keys' hashes must be in the app's key map.

```python
issuer = LocalIssuer()
verifier = issuer.verifier("https://idp.test/", "my-audience")  # build the app with this verifier
assert_user_routes_guarded(app, issuer=issuer, acting_key=ACTING_KEY, plain_key=PLAIN_KEY)
```

### Client

```python
import httpx
from warden.client import WardenAuth

mercator = httpx.Client(base_url="http://mercator.mercator.svc:8080", auth=WardenAuth.from_env("MERCATOR"))
```

* The key comes from `MERCATOR_API_KEY_FILE` (the ExternalSecret mount; preferred) or `MERCATOR_API_KEY`. A file is re-read when it changes, so a rotated key lands without a restart. Mount the Secret as a volume, not with `subPath`: a subPath mount never sees updates. Missing or empty fails at construction, not on the first call; if the file disappears later, each call raises with the path (never the key) in the message.
* `X-Request-Id` isn't forwarded, and a call that started without a `traceparent` (a cron job, a worker) has no trace id to pass on. Start one at the edge if you need those linked.
* Every request gets `Authorization: Bearer <key>` and, inside a request served under `install`, the caller's `traceparent`, so the next service's access line carries the same trace id. Headers you set explicitly win.
* Works with `httpx.Client` and `httpx.AsyncClient`.

A service that runs an OpenTelemetry SDK creates its own spans and propagates through it. `warden.trace` is the floor that every service gets regardless.

## Install

From the public GitHub tag (pip builds the wheel from source; there is no GitHub release or PyPI package):

```bash
# These commands are verified against v0.4.0. Use the tag the 0.5.0 release creates once it exists.
pip install "warden @ git+https://github.com/quorum-systems/warden@v0.4.0"
pip install "warden[server,user] @ git+https://github.com/quorum-systems/warden@v0.4.0"   # with extras
uv add "warden[server] @ git+https://github.com/quorum-systems/warden@v0.4.0"
```

Or from Quorum's Gitea PyPI registry, published on a `v*` tag:

```toml
[[tool.uv.index]]
name = "quorum"
url = "https://gitea.ops.quorumsystems.io/api/packages/quorum-actions/pypi/simple"
explicit = true

[tool.uv.sources]
warden = { index = "quorum" }
```

## Rotation and reload

Rotating a consumer's key:

1. `warden issue <file> <name> --grants … --rotate`, then `warden sync --apply`. The service now accepts both tokens, and the consumer's ExternalSecret hands it the new one.
2. Once the consumer runs the new token (its pods rolled), `warden retire <file> <name>` and sync again.

The service picks the new key map up **without a restart**. `ServiceAuth` reads the file at startup and then, at most every `reload_interval` seconds (default 5, `0` disables, negative is an error), a request notices that the file's identity (resolved path, device, inode, mtime, size) differs from the one last loaded, reads it, validates it exactly as at startup, and swaps the new map in as a single assignment under a lock. The check is one `stat` per interval, not per request, and `warden.mcp` goes through the same `ServiceAuth`, so both surfaces move together.

* **Kubernetes.** A projected Secret or ExternalSecret mount updates by pointing a symlink at a new directory. `stat` follows the symlink and the resolved path and inode change, so the swap is seen even when size and mtime don't. End to end, a new key is accepted after the ExternalSecret refresh interval, plus the kubelet's sync period, plus `reload_interval`. Mount the Secret as a volume, not with `subPath`: a `subPath` mount is never updated.
* **A bad file never replaces the map.** If the changed file can't be read, isn't JSON, isn't a list of entries, holds a bad name or hash, names an undeclared grant, or has a non-boolean `acts_for_users`, the old map stays in force: nothing refused starts to be accepted and nothing accepted starts to be refused. The error is logged once on `warden.keys` (never a token or a hash) and counted as `failed` when `metrics.watch_keys(auth)` is in use; the same bad content is not retried or logged again until the file changes. Deeply nested JSON (a 100000-deep array) and a file over 8 MiB are invalid content like any other, not an error that escapes.
* **A read error is not bad content.** If the file can't be *read* (a missing file, permissions, the process out of file descriptors), nothing is pinned: the file is tried again every interval, the log says `cannot read` with the real cause, it is counted once as `unreadable`, and the moment it can be read the current content is loaded. A revocation is never lost to a transient error. A file that is valid and empty (`[]`) does replace the map, because that is what revoking the last key produces: everyone is then refused, as at startup.
* **Thread-safe.** One checker at a time (others carry on with the current map), and a reader sees either the old map or the new one, never a partial one.
* **Remaining limit.** A key map given in an **environment variable** is fixed at process start and still needs a pod roll, as does a mount with `subPath`. `ServiceAuth` takes a file path, so the supported form is the mounted file.

## End-user context (`warden.user`)

A service key says which *service* is calling. When that service forwards a request on behalf of a signed-in person, the person's own OIDC token (a JWT from the identity provider) travels in the `X-User-Token` header (the name is configurable per route, see Options per route) next to the service's key in `Authorization`, and the receiving service checks both. Install `warden[user]` (and `warden[server]` for the FastAPI dependency).

```python
from warden.user import User, UserTokenVerifier

verifier = UserTokenVerifier(
    issuer="https://idp.example.com/application/o/app/",
    audience="my-api",  # a dedicated audience for this API: see the threat model
    jwks_url="https://idp.example.com/application/o/app/jwks/",
    groups_claim="groups",
)


@app.get("/v1/me")
def me(
    who: Annotated[Principal, Depends(auth.require("items:read"))],  # the calling service and what it may do
    user: Annotated[User, Depends(auth.require_user(verifier))],  # the person it acts for
) -> dict[str, Any]:
    return {"caller": who.name, "user": user.username, "groups": user.groups}
```

`User` is a frozen dataclass: `sub` (the provider's stable subject id; key your data on it), `username` (`preferred_username`, or `sub` when the token has none), `groups` (a tuple of strings; `()` when the claim is missing; anything that isn't a list of strings is an error, never coerced) and, since 0.5.0, `iat` (when the provider issued the token, whole seconds since the epoch, `None` if the token has no `iat`). `iat` is the last field, so `User(sub, username, groups)` still works, and it is left out of `==` and the hash: two Users are equal when `sub`, `username` and `groups` are. `verifier.verify(token)` is usable on its own, without FastAPI, and returns a `User` or raises `UserTokenError`.

`require_user` is a dependency you put **next to** `require(grant)`, not instead of it: it checks who the caller is and who it acts for, not what the caller may do, so `enforce` still reports a route that has only `require_user`. It is not a bare dependency on the verifier because the check that matters is the key's `acts_for_users` flag, which only the service's key map can answer; a dependency that saw only the token would make that check depend on resolution order.

`UserTokenVerifier(issuer, audience, jwks_url, groups_claim="groups", algorithms=("RS256", "ES256", "EdDSA"), leeway=30.0, *, jwks_ttl=300.0, refetch_interval=30.0, max_stale=3600.0, timeout=3.0, max_jwks_bytes=262144, allow_insecure_loopback=False, fetch=None, clock=time.monotonic, wall_clock=time.time)`:

| Parameter | Meaning |
| --- | --- |
| `issuer`, `audience` | compared to `iss` and `aud` exactly: no normalising, no trailing-slash forgiveness. `aud` in the token may be a string or a list that contains `audience`. |
| `jwks_url` | the provider's JWKS endpoint. `https` only. |
| `groups_claim` | the claim holding group names. |
| `algorithms` | the allow-list for the header `alg`. May hold only RS256/384/512, PS256/384/512, ES256/384/512, EdDSA; anything else (`none`, every `HS*`) is a `ValueError` at construction. |
| `leeway` | seconds of clock skew tolerated on `exp`, `nbf` and `iat`, 0 to 300. |
| `jwks_ttl` | seconds a fetched JWKS is used before it is refetched. |
| `refetch_interval` | the minimum seconds between fetch attempts, successful or not: the rate limit behind unknown-`kid` refetches and outage retries. |
| `max_stale` | seconds a cached key may still be used when the issuer can't be reached. |
| `timeout`, `max_jwks_bytes` | total seconds for the fetch, and the largest response accepted. |
| `allow_insecure_loopback` | allows a plain-`http` URL on a loopback host. For tests only. |
| `fetch` | replaces the network call with `fetch(url) -> bytes`: a test fixture, or your own client with a proxy or mTLS. |
| `clock`, `wall_clock` | `clock` is the monotonic clock of the JWKS cache; `wall_clock` is the epoch clock `max_age_s` is measured on. Both exist for tests. `exp`, `nbf` and `iat` themselves are checked by PyJWT against the system clock, so an injected `wall_clock` that runs behind the system clock lengthens the age window by the difference (one that runs ahead shortens it): in production leave the default. |

What is checked, in order, all before the token is trusted:

1. The token is at most 8 KiB, three segments, with no `crit` header, and the header `alg` is in the allow-list. This happens before any key is fetched and before any signature is looked at.
2. The `kid` selects the key; a token without a `kid` is accepted only when the JWKS has exactly one signing key. The key's type must fit the algorithm (RSA for RS/PS, EC on the matching curve for ES, Ed25519 or Ed448 for EdDSA), and a JWK that names an `alg` must name the header's. JWKS entries that are symmetric, private, encryption-only or an RSA key under 2048 bits are ignored.
3. The signature verifies, `iss` and `aud` match exactly (checked by warden itself as well as by PyJWT: 2.10.0 accepted an issuer that was only a substring of yours, GHSA-75c5-xw7c-p5pm, so the `user` extra requires PyJWT 2.10.1 or later), `exp`, `iss`, `aud` and `sub` are present, and `exp`, `nbf` and `iat` hold within `leeway`. When present, `iat` must be a real number (an int or a float): `true`, `"123"`, `null`, NaN and infinity are `user_claims_invalid`. 0.4.0 accepted `true` and `"123"`; no identity provider sends them.
4. `sub` is a non-empty string, `preferred_username` (if present) is a string, the groups claim (if present) is a list of strings, and none of `sub`, `username` or a group holds a control character or a line or paragraph separator (they end up in log lines; such a token is refused, `user_claims_invalid`).

**Token age: `verify(token, max_age_s=None)`.** With `max_age_s` set, `verify` also refuses a token the identity provider issued too long ago, whatever its `exp` says. The rule, applied after the signature and every claim above have verified:

1. `max_age_s` must be a positive, finite `int` or `float`. `0`, a negative number, NaN, infinity, a `bool` and a string raise `ValueError` before the token is looked at. `None` (the default) is no age check, exactly as in 0.4.
2. The token needs an `iat` that is a real number: none is `user_iat_missing`, a non-number is `user_claims_invalid`.
3. `now` is `wall_clock()` on the verifier. An `iat` later than `now + leeway` is `user_token_not_yet_valid` (it is already refused that way without `max_age_s`). An `iat` inside the leeway counts as age 0: a future issue time buys no extra seconds.
4. `age = now - iat`. `age > max_age_s` is `user_token_too_old`; `age == max_age_s` passes. The leeway is **not** added to `max_age_s`: a provider whose clock runs `s` seconds behind yours shortens the window by `s`, so give a short limit headroom (60 s is comfortable, 5 s is not).

`User.iat` is the claim as whole seconds: a fractional `iat` is floored (the age check itself uses the fraction), so an age computed from `User.iat` is never smaller than the true one. An `iat` further than 2**62 from the epoch, int or float, is clamped to that bound, so `User.iat` is never more than 19 digits. **The limit of this check:** `iat` is the identity provider's issue time and nothing records that a token was presented. Inside the window the same token passes as often as it is shown, and by whoever holds it. This is replay protection by recency only, not one-time use; it narrows how long a stolen or forwarded token works for the routes that ask for it, and does nothing about a token used twice within that time.

JWKS fetch policy: `https` only (plain `http` only for a loopback host and only with `allow_insecure_loopback=True`), no credentials in the URL, redirects refused, a hard total deadline of `timeout` (a server that trickles bytes or never answers is cut off on time: the fetch runs in a worker the caller waits for at most `timeout` seconds), at most `max_jwks_bytes`, certificates verified against the platform trust store, and the process proxy environment honoured for `https`. Keys are cached for `jwks_ttl`. A token naming an unknown `kid` causes at most one refetch per `refetch_interval`, and a failed fetch counts, so neither a flood of garbage `kid`s nor a down issuer makes the service hammer it. If the issuer is unreachable a cached key that matches is used for up to `max_stale` seconds; past that, or when no cached key matches, the token is refused: it fails closed. A JWKS with no usable key never replaces a good one. No lock is held while the issuer is being asked: one caller fetches, concurrent callers use a key they already hold (stale within `max_stale`) or wait, bounded, for that one fetch, so a slow issuer blocks only requests that have no key to use. The fetch blocks its own caller for at most `timeout` seconds, and `require_user` is a sync dependency, so FastAPI runs it in its threadpool. Deeply nested JSON in the JWKS or a token is a refused token, never a 500.

What a caller sees, and what the operator sees:

| Situation | HTTP | body `detail` | access line `outcome` | `auth_failures_total{reason}` |
| --- | --- | --- | --- | --- |
| no key, malformed key, unknown key | 401 | `unauthorized` | `unauthorized` | `missing` or `unknown` |
| key without `acts_for_users` (token or not) | 403 | `forbidden` | `user_context_not_allowed` | `user_context` |
| key may act for users, no `X-User-Token` | 401 | `unauthorized` | `user_token_missing` | `user_token` |
| two `X-User-Token` headers, or a token that isn't a JWT | 401 | `unauthorized` | `user_token_malformed` | `user_token` |
| algorithm not in the allow-list (`none`, `HS256`, ...) | 401 | `unauthorized` | `user_alg_not_allowed` | `user_token` |
| no `kid` and several keys / unknown `kid` / JWKS unreachable | 401 | `unauthorized` | `user_kid_required` / `user_kid_unknown` / `user_jwks_unavailable` | `user_token` |
| key type doesn't fit the algorithm | 401 | `unauthorized` | `user_key_mismatch` | `user_token` |
| bad signature | 401 | `unauthorized` | `user_signature_invalid` | `user_token` |
| expired / not yet valid | 401 | `unauthorized` | `user_token_expired` / `user_token_not_yet_valid` | `user_token` |
| wrong issuer / audience | 401 | `unauthorized` | `user_issuer_invalid` / `user_audience_invalid` | `user_token` |
| a claim missing or of the wrong type (`sub`, `exp`, `iat`, groups) | 401 | `unauthorized` | `user_claims_invalid` | `user_token` |
| route has `max_age_s` and the token was issued longer ago / has no `iat` | 401 | `unauthorized` | `user_token_too_old` / `user_iat_missing` | `user_token` |
| route has `unavailable_status=503` and the JWKS can't be fetched (no usable cached key) | 503, `Retry-After` (see below) | `unavailable` | `user_jwks_unavailable` | `user_token` |
| everything checks out | handler runs | | the handler's, and the line gains `user` | none |

Every user-token failure is the same 401 on the wire (one exception, opt-in per route: an unreachable provider, below), so a caller learns nothing about why; the access line and the metrics tell them apart. The token is never logged, never put in an exception message and never stored. `warden.fastapi` sets `request.state.user` and the access line gains `user` (the `sub`); a deployment where `sub` is personal data should treat that log field accordingly.

### Options per route

`auth.require_user(verifier, *, max_age_s=None, unavailable_status=401, header="X-User-Token")`. All three are checked when the dependency is built (`ValueError`), so a typo fails at startup and not on the first request.

```python
@app.post("/v1/secrets/{name}/reveal")
def reveal(
    name: str,
    who: Annotated[Principal, Depends(auth.require("items:reveal"))],
    # only a person who signed in within the last minute; an outage answers 503, not "sign in again"
    user: Annotated[User, Depends(auth.require_user(verifier, max_age_s=60, unavailable_status=503))],
) -> dict[str, str]: ...
```

* **`max_age_s`**: demand a recently issued token on this route only (the rule above). One verifier serves routes with and without it. It is replay protection by recency, not one-time use.
* **`unavailable_status`** (`401` default, or `503`): what a route answers when the identity provider can't be reached and no cached key can verify the token (`user_jwks_unavailable`). With `503` the body is `{"detail": "unavailable"}` and the response carries `Retry-After` set to the verifier's `refetch_interval` rounded up to whole seconds, at least 1 (30 with the default interval): the verifier asks the provider again at most once per interval, so retrying sooner can't see a recovery. **Only `user_jwks_unavailable` changes**; every other refusal stays 401 and 403, and the access-line `outcome` and `auth_failures_total` reason are the same either way. The trade-off: 401 reveals nothing about why, but a browser UI that treats 401 as "re-authenticate" then loops through the login page for as long as the provider is down. 503 tells an authenticated calling service that the provider is down (it can see that anyway) and nothing about the token. **Recommended for browser-facing routes**; the default stays 401 so 0.4 behaviour is unchanged. A 503 is also what an alert on the route's error ratio should count as the provider's fault, not as bad tokens.
* **`header`** (default `X-User-Token`, the constant `warden.keys.USER_TOKEN_HEADER`): the request header the token is read from, so a deployment can use the name its gateway already forwards. Only that header is read: with `header="X-Person-Token"`, a token in `X-User-Token` is ignored (the request is `user_token_missing`), and two headers of the configured name are ambiguous and refused (`user_token_malformed`) as before. Names compare case-insensitively. **The rule is an allow pattern:** `X-` followed by one or more dash-separated segments of ASCII letters and digits (`X-Person-Token`; no underscore, no dot), at most 64 characters. Anything else is a `ValueError`, and so are these names even though they fit the pattern: `X-Forwarded` and `X-Forwarded-*`, `X-Real-IP`, `X-Request-Id`, `X-Correlation-Id`, `X-Amzn-Trace-Id`, `X-B3-*`, `X-Cloud-Trace-Context`, `X-Original-*`, `X-HTTP-Method-Override`, and the credential-looking `X-Authorization`, `X-Api-Key` and `X-Auth-Token` (the service's key is in `Authorization`, and a second credential header name invites confusion).
  **Why a pattern and not a list of bad names.** Request-metadata headers (`Referer`, `User-Agent`, `Origin`, `Via`, `Range`, `Cache-Control`, ...) are written in clear text by nearly every proxy, CDN and load balancer access log, so a token carried in one is exposed in places warden can't see, and a list of names to refuse is never complete. Names with an underscore are silently dropped by nginx by default, so a name like `X_User_Token` would make every request a 401. Standard headers with a meaning of their own (`Authorization`, `Cookie`, `Host`, `Content-*`, the hop-by-hop headers) don't fit the pattern at all.
  **The header name is a deployment choice.** Every hop between the calling service and this one has to forward the same name, or strip it and set it itself; a gateway that strips only `X-User-Token` leaves a client-supplied `X-Person-Token` to reach the service, and the verified token is what protects you, not the name. A name that a proxy, a WAF or a load balancer adds, rewrites or logs changes where the token is exposed: pick one no intermediary treats specially, and keep it out of access logs on every hop (warden never logs it).

### Threat model

* **What `acts_for_users` trusts.** A key with the flag belongs to a service that may *present* an end user's token. warden trusts the service to forward only tokens of users who actually authenticated to it, for the request at hand. It does not trust the service to say who the user is: the user's identity is whatever the *verified token* says, and there is no header (`X-User`, `X-Forwarded-User`, ...) a calling service can set to name one. A key without the flag that sends a token is refused 403, not served as itself, so granting the flag is an explicit, reviewable line in the keys file. The flag does not widen the key's grants: the key's `require(grant)` still applies, and the handler decides what the *user* may do with `user.groups`. warden does not map groups to grants. Check both: the key allows the operation and the user's groups allow it.
* **Confused deputy.** A service with the flag can present any valid token it holds, so it can act as any user whose token it can obtain, up to its own grants. Keep the flag to services that are meant to act for users, give each such key the narrowest grants that work, and treat the flag like a privilege. A token alone is not enough to act (the attacker also needs an `acts_for_users` key), and a stolen key alone cannot act for a user (it needs a token).
* **Token forwarding limits.** A bearer token is valid for whoever holds it. warden does no token exchange (RFC 8693) and no sender-constraining (DPoP, mTLS-bound tokens), so every service the token passes through can replay it until it expires. Use a **dedicated audience** for this API in the identity provider, so a token minted for a browser app or for another API fails the `aud` check here, and keep one issuer per verifier (build one verifier per issuer if you trust several). warden does not look at `azp`, `scope` or `typ`.
* **Why asymmetric only.** A symmetric (`HS*`) token is verified with a shared secret, and a JWKS publishes only public keys, so a verifier that accepted `HS256` would be tricked into using the public key bytes as the secret, which anyone can do (algorithm confusion). `none` skips verification altogether. Both are refused when the verifier is built and again at the header, before any key is fetched. Some providers sign with `HS256` until a signing key is assigned: assign an RSA or EC key in the provider, and a service that gets `user_alg_not_allowed` in its log knows why.
* **Replay window.** A token is accepted until its `exp` plus `leeway` (30 s by default), by anyone who holds it, as many times as they like: there is no `jti` memory, which would need shared state. A route built with `max_age_s` shortens that window to the limit for that route (`iat` plus `max_age_s`), still without one-time use. Revoking a user or a session at the provider does not stop a token already issued. Keep provider token lifetimes short (minutes) and `leeway` small. Rotating a signing key takes effect within `jwks_ttl` (5 minutes by default) for keys that are removed, and immediately (one rate-limited refetch) for keys that are added.
* **Fail closed.** An unreachable or garbled JWKS, an oversized response, a redirect, a non-`https` URL, an unknown `kid`, a key that doesn't fit the algorithm, a missing required claim: all 401. The one exception is deliberate and bounded: a cached, matching key keeps working for `max_stale` while the issuer is down.
* **Not in scope.** warden does not authenticate end users, keep sessions, or decide what a user may do. It verifies a token and hands the handler a `User`.

## Licence

Apache-2.0, see `LICENSE`.
