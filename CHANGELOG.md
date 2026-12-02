# Changelog

Versions follow semantic versioning. Releases before 0.4.0 are the tags `v0.1.0` to `v0.3.0`.

## 0.5.0

Additive release on 0.4.0: per-route options for end-user tokens, a public contract for `warden.routes`, and one fix. A route that passes none of the new options behaves as in 0.4.0, with the two tightenings listed under Changed.

### Fixed

* **The access line could answer 500.** It read `request.state.user.sub` unguarded, so a service that put a plain string, or any object without a string `sub`, on `request.state.user` got a 500 on every person-token request. The `user` field now takes a `User`, an object with a string `sub` or a plain string, ignores anything else, and is cut to 256 characters (255 plus `…`). Writing the line can no longer fail a request: an error gathering the fields, or an exception a handler's `emit` or a filter on the access logger lets escape, is logged once per kind on `warden.fastapi` at WARNING (stage and exception type, no request data) and the response goes out unchanged. A formatter error inside a standard-library handler is swallowed by `logging` itself (it prints to stderr) and never reaches warden. **warden 0.4.0 is affected.**

### Added

* **Token age.** `UserTokenVerifier.verify(token, max_age_s=None)` and `ServiceAuth.require_user(verifier, max_age_s=)` refuse a token issued more than `max_age_s` seconds ago (`user_token_too_old`) or with no `iat` (`user_iat_missing`), whatever its `exp`. It is recency, not one-time use. The rule (README, End-user context): `max_age_s` is a positive finite number, age is `wall_clock() - iat` on the verifier, an `iat` beyond the leeway is `user_token_not_yet_valid`, one inside it counts as age 0, `age == max_age_s` passes, the leeway is not added. `UserTokenVerifier(..., wall_clock=time.time)` is the clock it is measured on (an injected clock behind the system clock lengthens the window: leave the default in production). `User` gains `iat: int | None = None` as its last field (the floor of the claim, clamped to ±2**62), excluded from `==` and the hash. `LocalIssuer.token` gains `iat=` and `without_iat=`.
* **503 for an identity-provider outage.** `require_user(verifier, unavailable_status=401)`; with `503` a route answers `user_jwks_unavailable` (and only that) 503 with `{"detail": "unavailable"}` and a `Retry-After` equal to the verifier's `refetch_interval` rounded up (30 by default), so a UI that treats 401 as "sign in again" does not loop through login during an outage. The default is 401. The access-line `outcome` and the metrics reason are unchanged.
* **Configurable header.** `require_user(verifier, header="X-User-Token")`. The name must match an allow pattern: `X-` then dash-separated ASCII letters and digits (no underscore or dot), at most 64 characters, case-insensitive, and not `X-Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `X-Request-Id`, `X-Correlation-Id`, `X-Amzn-Trace-Id`, `X-B3-*`, `X-Cloud-Trace-Context`, `X-Original-*`, `X-HTTP-Method-Override`, `X-Authorization`, `X-Api-Key` or `X-Auth-Token` (`ValueError`). Request-metadata headers are logged in clear by proxies and CDNs, and nginx drops underscore names, which is why it is a pattern and not a list of bad names. 0.5.0 is unreleased, so this narrows nothing that shipped. `USER_TOKEN_HEADER` stays the default. Only the configured header is read.
* **`warden.testing`.** `assert_user_routes_guarded(..., header=None)`: each route is probed in the header its `require_user` was built with, `header=` forces one for all; a route with `max_age_s` also gets a stale token and one with no `iat`. A route that declares two different `require_user` dependencies fails the check with a message naming the route, instead of probing one silently.
* **`warden.routes` is public API** (semver): `flatten_app`, `FlatRoute` (`path`, `methods`, `kind`, `mounts`, `is_mount`, `has_children`, `catch_all`) and `UnknownRouteError`, pinned by a contract test. New: `FlatRoute.dependency_calls()`, the declared dependency callables FastAPI runs for the route. `FlatRoute.dependant` and `FlatRoute.overrides` are not part of the contract, and `__all__` is now exactly the three public names (`flatten_routes`, `effective_route_path`, `in_scope` and `label` stay importable and are internal). Depend on `assert_routes_guarded` for guard checks, not on `FlatRoute`.
* Draft ADRs for token max-age semantics, 503 for a provider outage and the configurable header (`docs/adrs/drafts/`).

### Changed

* `iat`, when present, must be an int or a float: `true`, `"123"`, `null`, NaN and infinity are `user_claims_invalid` (PyJWT accepted the first two, and so did 0.4.0). No identity provider sends them.
* The access line's `user` is read from `request.state.user` as described under Fixed; an object whose `sub` is not a non-empty string no longer reaches the log call.
* The README states that `warden.routes` reads FastAPI and Starlette internals in three places (`effective_route_path`, `_low_priority`, `_mounted_app`) and that failing closed on an unknown entry is the contract.

### Compatibility

* No new required dependency, no change to the key map or the keys file, `warden.user` and `warden.fastapi` import as before.
* `User(sub, username, groups)` still constructs, and equality is unchanged.

## 0.4.0

General-purpose release: another organisation can depend on the library and keep its own layout. Every default preserves 0.3 behaviour.

### Security fix

* **Route-guard checks now see inside included routers.** On FastAPI 0.16x, `app.include_router(...)` appears in `app.routes` as one opaque entry with no `path` and no `dependant`. `ServiceAuth.enforce` and `warden.testing.assert_routes_guarded` skipped it, so an unguarded route inside an included router passed both. **warden 0.3.0 and earlier are affected.** All route walks (`enforce`, `assert_routes_guarded`, `assert_user_routes_guarded`, `Metrics.seed_routes`) now use `warden.routes.flatten_routes`, which returns each reachable route with its full path and effective dependencies (router, include and app level) and walks mounted apps. An entry it can't classify fails the check instead of being skipped. To check an existing service, upgrade and run `assert_routes_guarded` on the built app; a service that passed before may now fail, for routes it never had checked, which is the point. The same release also checks FastAPI 0.165 frontend routes (`app.frontend()`, kept in a separate low-priority list that is never in `app.routes`), routes outside the prefix that can still match inside it (`/{rest:path}`, `/{ver}/admin`, a mount at `/`: name `/` in `public` for a single-page-app mount), and guards replaced in `dependency_overrides`; `public` also takes `"GET /v1/x"` to exempt one method. The access line's `route` and the metrics' `route` label are now the full path for routes in included routers (they were the router-relative path, shared by a router included twice), so such a service's series change label values on upgrade.

### Security hardening (review of this release)

* **Key reload.** A read error (out of descriptors, permissions, a vanishing file) no longer pins the file's stamp, which could leave a revoked key accepted for good: it is retried every interval, logged as `cannot read`, counted as `unreadable`; only invalid content is `failed`. A key file over 8 MiB or nested thousands deep is invalid content, not an escaping `RecursionError`. The same hash under two names is refused at load.
* **PyJWT floor is now 2.10.1** (2.10.0 accepted an `iss` that was a substring of the configured issuer, GHSA-75c5-xw7c-p5pm / CVE-2024-53861), and `iss` and `aud` are also compared exactly by warden itself.
* **JWKS fetch** has a hard total deadline and holds no lock across the network; a slow issuer blocks only requests with no key to use. Deeply nested JSON in the JWKS or a token is a 401-class failure, not a 500. `sub`, `username` and group names containing control characters or line or paragraph separators are refused, and the access line escapes control characters in every string field.
* **Vault paths.** Templates and mounts are an allowlist (segments of letters, digits, `_`, `.`, `-`, not starting with `-` or `.`, `{service}` exactly once) and every `vault` call puts `--` before the path. `warden sync` prints the effective mount and template to stderr, and `--no-config` ignores `warden.toml` (read from the working directory: don't run sync in a directory you don't trust without it).
* Metrics label notes: a route in a mounted app is labelled with the inner path, and `StaticFiles` and frontend 200s are `unmatched`.

### Upgrade notes

* **`*` and `reveal`.** `*` means every grant the service declares, so a key holding `*` gains `reveal` only once the service's code and keys file declare a `reveal` grant. Upgrading warden alone changes no key's access.
* `<service>_key_reloads_total` (only with `watch_keys`) has a third result, `unreadable`.

### Added

* **License.** Apache-2.0 (`LICENSE`, SPDX `license` in the package metadata).
* **Configurable sync paths.** The Vault path template (default `k8s/services/{service}`), the KV mount (default `secret`), a SOPS path regex (default none) and the SOPS encrypted fields (default `token,previous`), by flag, `WARDEN_*` environment variable or `warden.toml`, in that order of precedence, strictly parsed.
* **End-user context**, `warden.user` (optional extra `warden[user]`): `UserTokenVerifier` checks an OIDC token with asymmetric algorithms only, a cached and rate-limited JWKS, and `exp`/`nbf`/`iat`/`iss`/`aud`/`sub`; `ServiceAuth.require_user` is the FastAPI dependency; the keys file gains `acts_for_users` per key; the access line gains `user`; `warden.testing` gains `LocalIssuer` and `assert_user_routes_guarded`.
* **`reveal` action** in the grant grammar, implied by no other action.
* **Key-map reload.** `ServiceAuth(..., reload_interval=5.0)` reloads the key-map file when it changes (including a Kubernetes projected-secret symlink swap); a file that doesn't validate keeps the old map. `Metrics.watch_keys(auth)` counts `<service>_key_reloads_total{result}`.
* `warden issue` and `warden grants` take `--acts-for-users` / `--no-acts-for-users`; `warden list` shows a `USERS` column once a key uses the flag.

### Changed

* `warden.mcp.McpGuard` reads the key map through `ServiceAuth.authenticate` on each request instead of keeping the map it was built with, so a reload reaches the MCP surface.
* `HashMap` raises `ValueError` for every malformed key map (it could raise `KeyError` or `TypeError` before).
* `warden sync --mount` has no literal default in the parser; the default `secret` comes from the settings.
* The SOPS rule error no longer names a particular repo layout.

### Compatibility

* A 0.3 keys file and a 0.3 hash map load unchanged; `acts_for_users` is written only when true, so files that don't use it are byte-identical. A hash-map field this version doesn't know is still ignored.
* The default `sync` plan is byte-for-byte the 0.3 plan (a regression test pins it).
* `<service>_auth_failures_total` still exports exactly its three series unless the service uses end-user tokens (`user_token`, `user_context` appear on first use).
