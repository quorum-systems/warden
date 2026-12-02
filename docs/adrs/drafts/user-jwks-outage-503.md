# ADR-NNNN: A route can answer 503, not 401, when the identity provider is unreachable

* Status: Proposed (stub, 0.5.0)
* Date: 2026-12-02
* Decision type: Architecture
* Scope: Application layer
* Summary: `require_user(verifier, unavailable_status=503)` answers `user_jwks_unavailable`, and only that outcome, with 503 and a `Retry-After`; every other refusal stays 401 or 403. The default stays 401.
* Owners: warden maintainers

## Context

`require_user` answers every refusal 401 with the same body, so a caller learns nothing about why. When the identity provider is unreachable and no cached key can verify a token, that is the one refusal that is not the caller's fault. A browser UI that treats 401 as "re-authenticate" sends the person to the provider's login page, which is down, and loops for the length of the outage.

## Considered Options

### Option 1: keep 401 for everything

Nothing leaks about the token, and nothing changes. The UI loop remains.

### Option 2: 503 for every route (a new default)

Fixes the loop but changes 0.4 behaviour for services that rely on a uniform 401, and tells every client when the provider is down.

### Option 3: a per-route option, default 401 (chosen)

A route opts in; the default is exactly 0.4.

## Decision

`require_user(verifier, *, unavailable_status=401)` accepts 401 or 503 (anything else is a `ValueError`). With 503, a `user_jwks_unavailable` refusal answers 503, body `{"detail": "unavailable"}`, header `Retry-After` set to the verifier's `refetch_interval` rounded up to whole seconds, at least 1 (30 with the default), the access-line `outcome` and the metrics reason unchanged. The verifier asks the provider again at most once per interval, so a sooner retry cannot see a recovery. Only authenticated acting services reach this refusal (the key is checked first), and the body says nothing about the token.

## Consequences

* A browser-facing route can tell the UI "try again" instead of "sign in again". README recommends 503 for those routes.
* A calling service can distinguish an outage from a bad token on opted-in routes. It could already see the outage by other means.
* Error-ratio alerts on those routes count the provider's outage as 5xx, which is the right owner for it.

## Reversibility

An optional argument whose default is the old behaviour. Removing it affects only the routes that opted in.
