# ADR-NNNN: The header that carries the user token is configurable per route, and some names are refused

* Status: Proposed (stub, 0.5.0)
* Date: 2026-12-02
* Decision type: Architecture
* Scope: Security
* Summary: `require_user(verifier, header="X-User-Token")` reads the token from a configurable header. The name must match an allow pattern (`X-` then dash-separated ASCII letters and digits, at most 64 characters) and not be a forwarding, tracing, method-override or credential-looking name.
* Owners: warden maintainers

## Context

warden hard-coded `X-User-Token`. A deployment whose gateway already forwards (or strips) another name had to rename it everywhere or fork. The service's own key stays in `Authorization`; a user token in that header would collide with it.

## Considered Options

### Option 1: keep one hard-coded name

Simple, and a deployment-wide constant, but not every gateway can use it.

### Option 2: a free-form name, or any RFC 9110 name minus a refuse list

Flexible, but a refuse list is never complete: it accepted `Referer`, `User-Agent`, `Origin`, `Via` and `Range`, which proxies and CDNs write to their access logs in clear, and underscore names, which nginx drops by default.

### Option 3: an allow pattern per route, default unchanged (chosen)

The default is the old name. Only `X-` names made of dash-separated letters and digits pass, which excludes every standard request header and every name a common proxy mangles; a short explicit list removes the `X-` names that carry forwarding, tracing or credentials.

## Decision

`require_user(verifier, *, header=USER_TOKEN_HEADER)`. The name must be `X-` followed by one or more dash-separated segments of ASCII letters and digits (no underscore or dot), at most 64 long, compared case-insensitively, and not `X-Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `X-Request-Id`, `X-Correlation-Id`, `X-Amzn-Trace-Id`, `X-B3-*`, `X-Cloud-Trace-Context`, `X-Original-*`, `X-HTTP-Method-Override`, `X-Authorization`, `X-Api-Key` or `X-Auth-Token`. Only the configured header is read; the duplicate-header refusal applies to it. `warden.testing.assert_user_routes_guarded` follows each route's header, or takes `header=`.

## Consequences

* The header name is a deployment choice: every hop must forward or strip the same name, and a name an intermediary adds, rewrites or logs changes where the token is exposed. The README says so.
* A route that names another header does not read `X-User-Token`, so a token sent in the old name is `user_token_missing`.
* The explicit exclusions can grow in a minor version; that only turns a previously accepted name into a `ValueError` at startup. The pattern is the rule: a name outside it is never accepted.

## Reversibility

An optional argument with the old default. Removing it is a minor-version change that affects only routes that name a header.
