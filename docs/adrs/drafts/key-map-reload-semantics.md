# ADR-NNNN: The service reloads its key map from the file, and a bad file never replaces it

* Status: Proposed (stub, 0.4.0)
* Date: 2026-12-01
* Decision type: Architecture
* Scope: Application layer
* Summary: `ServiceAuth` re-reads its key-map file when its identity changes (checked at most every `reload_interval` seconds), swaps the new map in atomically if it validates, and keeps the old map on any failure.
* Owners: warden maintainers

## Context

Before 0.4 the key map was read once at startup, so a rotation needed a pod roll. A mounted Secret already updates in place (a symlink swap), so the file is current; the process is not.

## Considered Options

### Option 1: keep rolling pods on a change

No code, but every rotation restarts the service and the roll has to be wired (a reloader) and verified.

### Option 2: reload on every request

Always current, one file read per request.

### Option 3: stat at most every N seconds, reload on a changed identity, keep the old map on failure (chosen)

One `stat` per interval. Identity is the resolved path, device, inode, mtime and size, so a symlink swap is seen even when size and mtime match.

## Decision

We will check the file at most every `reload_interval` seconds (default 5, 0 disables). A changed file is parsed and validated exactly as at startup; on success the map is swapped in as one assignment under a lock; on invalid content (not JSON, nested too deeply, over 8 MiB, bad entry, duplicate hash, undeclared grant, non-boolean flag) the previous map stays, the error is logged once and counted as `failed`, and the same bad content is not retried until the file changes. A read error (missing file, permissions, out of descriptors) is a different case: nothing is pinned, the file is retried every interval and counted as `unreadable`, so a transient error can never freeze an old map in place. A valid empty map does replace the old one, because that is what revoking the last key produces.

## Consequences

* A rotation reaches the service after the Secret refresh, the kubelet sync and one interval, with no restart.
* A corrupt file can never open or empty the service; it is visible in the log and in `<service>_key_reloads_total{result="failed"}`.
* The MCP guard reads the live map through the same object, so both surfaces move together.
* An environment-variable key map and a `subPath` mount still need a roll.

## Reversibility

`reload_interval=0` restores the 0.3 behaviour exactly.

## To complete

* Confirm the end-to-end latency on a real projected Secret in the first adopting cluster.
