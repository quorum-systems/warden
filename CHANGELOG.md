# Changelog

Versions follow semantic versioning. Releases before 0.4.0 are the tags `v0.1.0` to `v0.3.0`.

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
