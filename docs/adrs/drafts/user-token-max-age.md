# ADR-NNNN: A route can demand a recently issued user token, and that is recency, not one-time use

* Status: Proposed (stub, 0.5.0)
* Date: 2026-12-02
* Decision type: Architecture
* Scope: Security
* Summary: `verify(token, max_age_s=)` and `require_user(verifier, max_age_s=)` refuse a user token whose `iat` is older than the limit, or missing, on the verifier's wall clock. It narrows the replay window per route and does not make a token single-use.
* Owners: warden maintainers

## Context

A bearer user token is valid until `exp`, for whoever holds it. Some operations (revealing a secret, changing a credential) should require a person who authenticated moments ago, while the rest of the API accepts a token for its normal lifetime. Per-route recency is a property of the route, not of the identity provider's token lifetime or of the verifier.

## Considered Options

### Option 1: shorten the provider's token lifetime

Affects every route and every client of the provider, and the provider is not ours to tune per operation.

### Option 2: one-time use with a `jti` store

Real replay protection, but it needs shared state (a cache or database) across replicas and a failure policy when that state is down. A new stateful component for a library that has none.

### Option 3: an age limit on `iat`, per call (chosen)

No state, no new dependency, one argument. Honest about its limit: the same token passes repeatedly inside the window.

## Decision

`verify(token, max_age_s=None)` and `require_user(verifier, max_age_s=None)`. `max_age_s` is a positive finite int or float (anything else is a `ValueError`). With it set: no `iat` is `user_iat_missing`; an `iat` that is not a real number is `user_claims_invalid`; `iat` later than `now + leeway` is `user_token_not_yet_valid`; an `iat` inside the leeway counts as age 0; `age = now - iat` on the verifier's `wall_clock`; `age > max_age_s` is `user_token_too_old`, whatever `exp` says; `age == max_age_s` passes; the leeway is not added to the limit. `User.iat` is the floor of the claim, clamped to ±2**62, as a last field excluded from equality.

## Consequences

* A route can require a fresh sign-in without changing anything at the provider or on other routes.
* It is recency only. A token captured inside the window can be replayed inside it. Where that matters, the answer is a one-time-use mechanism (a `jti` store, DPoP or mTLS-bound tokens), which would be a new ADR.
* A provider clock that runs behind ours shortens the window by the skew, so short limits need headroom.
* `exp`, `nbf` and `iat` are still checked by PyJWT against the system clock; `wall_clock` exists so the age rule is testable, and an injected one that runs behind the system clock lengthens the window by the difference.

## Reversibility

An optional argument that defaults to off. Removing it is a minor-version change that affects only routes that use it.
