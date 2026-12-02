# ADR-NNNN: A key may forward end-user tokens only if its keys-file entry says so

* Status: Proposed (stub, 0.4.0)
* Date: 2026-12-01
* Decision type: Architecture
* Scope: Security
* Summary: A service key can present an end user's OIDC token only when its keys-file entry carries `acts_for_users: true`; the user's identity comes only from the verified token, never from a header the calling service sets.
* Owners: warden maintainers

## Context

warden authenticates *services* by key. A service that serves signed-in people needs to pass the person's identity to the services it calls. The options are a forwarded user token that the receiver verifies, or a header naming the user that the receiver trusts because the caller's key is valid. A header makes every holder of a valid key able to name any user.

## Considered Options

### Option 1: a trusted `X-User` header set by the calling service

Cheapest. The receiver has no way to tell a legitimate forward from a service naming whichever user it likes, so the key becomes a skeleton key for every user.

### Option 2: the user's signed token in `X-User-Token`, accepted from any valid key

The identity is proven by the identity provider's signature. But a key that was never meant to act for users can start doing so, and nothing in the keys file shows who can.

### Option 3: the signed token, accepted only from keys flagged `acts_for_users` (chosen)

The privilege is an explicit, reviewable line in the keys file. A key without it that sends a token is refused 403, not served as itself.

## Decision

We will accept an end-user token only from a key whose entry has `acts_for_users: true` (default false, strictly boolean, carried in the hash map only when true). The user's identity is whatever the verified token says. There is no header that names a user.

## Consequences

* A service with the flag can present any valid token it holds, so it can act as any user whose token it can obtain, up to its own grants (confused deputy). The flag is a privilege to review, and keys that carry it should have the narrowest grants that work.
* A token alone is not enough to act, and a key alone cannot act for a user.
* The flag does not widen grants and warden does not map groups to grants: the handler checks both the key's grant and the user's groups.
* No token exchange (RFC 8693) and no sender-constraining (DPoP, mTLS-bound tokens): every service the token passes through can replay it until `exp`. A dedicated audience for the API limits where a token is useful.

## Reversibility

The hash-map field is additive and ignored by 0.3 readers. Removing the feature means dropping the dependency and the flag; keys files that carry it stay valid for the CLI of this version.

## To complete

* Name the first adopting service and record its grants review.
* Decide whether to add sender-constrained tokens if a deployment needs a replay window shorter than the token lifetime.
