# ADR-NNNN: `reveal` is a distinct action and no action implies it

* Status: Proposed (stub, 0.4.0)
* Date: 2026-12-01
* Decision type: Architecture
* Scope: Security
* Summary: The grant grammar gains the action `reveal`, matched exactly like every other action; neither `admin` nor `read` implies it, and `*` still expands to every grant a service declares.
* Owners: warden maintainers

## Context

Some resources have two different reads: one that says a credential exists and one that returns its value. A service needs to give a caller the first without the second. The grammar had `read`, `create`, `update`, `delete` and `admin`. Grants are matched exactly and no action implies another today, so the question was only whether `reveal` should be the first exception.

## Considered Options

### Option 1: `admin` implies `reveal`

Convenient, but it would introduce the first implication in a grammar that has none, and widen every existing `admin` key silently when a service starts declaring `reveal`.

### Option 2: `read` implies `reveal`

Defeats the purpose.

### Option 3: a separate action implied by nothing (chosen)

Existing grants keep their meaning. Giving `reveal` is an explicit entry in a key's list.

## Decision

We will add `reveal` to the actions and imply it from nothing. The one expansion remains `*`, which stands for every declared grant: a service that declares `reveal` gives it to keys that hold `*`, so a key that must not reveal holds an explicit list.

## Consequences

* No existing key changes behaviour: a service that does not declare `reveal` has nothing to match.
* The keys-file validator, the grant parser and the MCP guard accept `reveal`.
* The `*` wildcard is the footgun: reviewing a key that holds `*` now includes asking whether it should reveal.

## Reversibility

Removing `reveal` would reject keys files that use it; adding implication later is a grammar change and needs its own ADR.

## To complete

* Decide whether `*` should stop expanding to `reveal` (a safer default with an explicit opt-in) before the first service declares it.
