# ADR-NNNN: End-user tokens are verified with asymmetric algorithms only

* Status: Proposed (stub, 0.4.0)
* Date: 2026-12-01
* Decision type: Architecture
* Scope: Security
* Summary: `warden.user` accepts only RS/PS/ES/EdDSA signatures against a JWKS fetched over https, refuses `none` and every `HS*`, and checks the header algorithm before any key is fetched or signature verified.
* Owners: warden maintainers

## Context

An OIDC token is a JWT whose header names its own algorithm. Verifiers that trust the header can be tricked: `none` skips verification, and an `HS256` token can be verified with the provider's public key bytes as the HMAC secret, which anyone can compute. Some providers sign with `HS256` until a signing key is assigned.

## Considered Options

### Option 1: accept what the provider signs, including `HS256` with a shared client secret

Works with a misconfigured provider, but a shared secret has to reach every verifier and the key-confusion class of attack stays reachable.

### Option 2: a configurable allow-list that may include `HS*`

A flag that allows the dangerous algorithm gets set by the person who hit the error.

### Option 3: an allow-list that can only hold asymmetric algorithms (chosen)

`none` and `HS*` cannot be configured. The key type must also fit the algorithm, and a JWK that names an `alg` must name the header's.

## Decision

We will allow only RS256/384/512, PS256/384/512, ES256/384/512 and EdDSA. The default allow-list is RS256, ES256 and EdDSA; widening it is explicit. The header algorithm, `crit`, token size and shape are checked before any key is fetched. JWKS is fetched over https only (loopback http for tests behind an explicit flag), with a timeout, a size cap, no redirects, a rate-limited refetch for unknown `kid`s, and a bounded stale window; it fails closed.

## Consequences

* A provider that signs with `HS256` is refused with `user_alg_not_allowed` in the access log; the fix is a signing key at the provider, not a warden flag.
* PyJWT with `cryptography` is an optional extra (`warden[user]`), not a runtime dependency of the base package.
* One issuer per verifier.

## Reversibility

Widening the allow-list within the asymmetric family is a constructor argument. Allowing a symmetric algorithm would be a new ADR, not a flag.

## To complete

* Record which providers have been tried against a real JWKS.
