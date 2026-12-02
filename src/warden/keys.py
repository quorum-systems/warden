"""Keys: the token format, the SOPS keys file the operator edits, and the hash map a service loads.

Keys file (`gitops/secrets/<group>/<service>/keys/service-keys.sops.yaml` in quorum/platform; only `token` is
encrypted):

    service: bowdler          # also the Vault path segment
    prefix: bdl               # every token starts with `<prefix>_`
    grants: moderations:create   # comma list the service declares; every key's grants are checked against it
    keys:
      - name: marked-words    # consumer; shows up in the service's metrics and logs
        token: bdl_...
        previous: bdl_...     # only during a rotation: still accepted, no longer handed out
        grants: "*"           # or "moderations:create,..."
        acts_for_users: true  # optional, default false: this consumer may forward an end user's token (warden.user)

Hash map (what the service loads, synced to Vault and mounted by an ExternalSecret), JSON, one entry per accepted
token, so a consumer mid-rotation has two:

    [{"name": "marked-words", "sha256": "<hex>", "grants": "*"}]

`acts_for_users` appears in an entry only when it is true, so a map for keys that don't use it is byte-identical to a
0.3 map, and a service reading a map with a field it doesn't know ignores that field.

A token is 256 random bits, so an unsalted SHA-256 can't be reversed and the hash map is not a secret.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import unicodedata
from dataclasses import dataclass
from dataclasses import replace as dc_replace
from typing import Any

from warden import grants as g

NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
PREFIX = re.compile(r"^[a-z]{2,8}$")
HASH = re.compile(r"^[0-9a-f]{64}$")
ACTS_FOR_USERS = "acts_for_users"
# The header a calling service puts an end user's token in (warden.user). Authorization stays the service's own key.
MAX_KEYMAP_BYTES = 8 * 1024 * 1024  # a map holds ~200 bytes per key: this is tens of thousands of keys
USER_TOKEN_HEADER = "X-User-Token"  # noqa: S105 - a header name and not a secret


# Characters that can forge or reshape a log line or a terminal: C0 and C1 controls (newline, escape, NEL, DEL), and the
# Unicode line and paragraph separators.
_UNSAFE_CATEGORIES = frozenset({"Cc", "Zl", "Zp"})


def has_unsafe_chars(value: str) -> bool:
    """True if `value` holds a control character or a line or paragraph separator."""
    return any(unicodedata.category(c) in _UNSAFE_CATEGORIES for c in value)


def escape_unsafe(value: str) -> str:
    """`value` with every control character and line or paragraph separator written as an escape (`\\n`, `\\x1b`,
    `\\u2028`), so it can be logged on one line. Unchanged, and the same object, when there is nothing to escape."""
    if not has_unsafe_chars(value):
        return value
    return "".join(
        c.encode("unicode_escape").decode() if unicodedata.category(c) in _UNSAFE_CATEGORIES else c for c in value
    )


def new_token(prefix: str) -> str:
    return f"{prefix}_{secrets.token_urlsafe(32)}"


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class Key:
    name: str
    token: str
    grants: str
    previous: str | None = None
    acts_for_users: bool = False

    def retired(self) -> Key:
        """This key with its previous (mid-rotation) token dropped."""
        return dc_replace(self, previous=None)

    def edited(self, grants: str, acts_for_users: bool) -> Key:
        """This key with new grants and user-forwarding flag; the token and any previous token are kept."""
        return dc_replace(self, grants=grants, acts_for_users=acts_for_users)

    def doc(self) -> dict[str, str | bool]:
        d: dict[str, str | bool] = {"name": self.name, "token": self.token}
        if self.previous:
            d["previous"] = self.previous
        d["grants"] = self.grants
        if self.acts_for_users:
            d[ACTS_FOR_USERS] = True
        return d


def _flag(value: object, where: str) -> bool:
    """`acts_for_users` is a real boolean or absent. A string like "false" is truthy in Python, so coercing it would
    turn a typo into a grant of trust; refuse instead."""
    if value is None:
        return False
    if not isinstance(value, bool):
        raise ValueError(f"{where}: {ACTS_FOR_USERS} must be true or false, got {value!r}")
    return value


def _check_key(k: Key, prefix: str, declared: frozenset[str]) -> None:
    """One consumer's entry: a valid name, tokens in the service's prefix, grants the service declares."""
    if not NAME.match(k.name):
        raise ValueError(f"bad consumer name {k.name!r}")
    for t in (k.token, k.previous):
        if t is not None and not t.startswith(prefix + "_"):
            raise ValueError(f"token for {k.name} doesn't start with {prefix}_")
    g.parse(k.grants, declared)


@dataclass(frozen=True, slots=True)
class KeysFile:
    service: str
    prefix: str
    grants: frozenset[str]
    keys: tuple[Key, ...]

    @classmethod
    def parse(cls, doc: dict[str, Any]) -> KeysFile:
        try:
            service, prefix = str(doc["service"]), str(doc["prefix"])
            declared = g.parse(str(doc["grants"]))
            if g.ALL in declared:
                raise ValueError("a service declares its grants by name, not *")
            keys = tuple(
                Key(
                    str(k["name"]),
                    str(k["token"]),
                    str(k["grants"]),
                    str(k["previous"]) if k.get("previous") else None,
                    _flag(k.get(ACTS_FOR_USERS), str(k["name"])),
                )
                for k in doc.get("keys") or []
            )
        except (KeyError, TypeError) as e:
            raise ValueError(f"keys file is missing or mistyped field {e}") from None
        if not NAME.match(service) or not PREFIX.match(prefix):
            raise ValueError("service must be a lowercase name and prefix 2-8 lowercase letters")
        names = [k.name for k in keys]
        for k in keys:
            _check_key(k, prefix, declared)
        if len(set(names)) != len(names):
            raise ValueError("duplicate consumer name in keys file")
        return cls(service, prefix, declared, keys)

    def hash_map(self) -> list[dict[str, str | bool]]:
        return [
            {"name": k.name, "sha256": digest(t), "grants": k.grants}
            | ({ACTS_FOR_USERS: True} if k.acts_for_users else {})
            for k in self.keys
            for t in (k.token, k.previous)
            if t is not None
        ]


@dataclass(frozen=True, slots=True)
class Principal:
    """The caller, as a service sees it."""

    name: str
    grants: frozenset[str]
    acts_for_users: bool = False


def bearer(authorization: str | None) -> str | None:
    """The token of an `Authorization: Bearer <token>` header value, or None when no bearer credential was presented
    (absent, another scheme, or an empty token). The one parser behind the HTTP dependency and the MCP guard."""
    scheme, _, token = (authorization or "").partition(" ")
    token = token.strip()
    return token if scheme.lower() == "bearer" and token else None


def _entry(e: object, declared: frozenset[str]) -> tuple[str, Principal]:
    if not isinstance(e, dict):
        raise ValueError("key map entries must be JSON objects")
    name, sha, spec = e.get("name"), e.get("sha256"), e.get("grants")
    if not (isinstance(name, str) and isinstance(sha, str) and isinstance(spec, str)):
        raise ValueError(f"key map entry for {name!r} needs string name, sha256 and grants")
    if not NAME.match(name) or not HASH.match(sha):
        raise ValueError(f"bad entry for {name!r} in key map")
    return sha, Principal(name, g.parse(spec, declared), _flag(e.get(ACTS_FOR_USERS), name))


class HashMap:
    """The service side: hashes to consumers, checked in constant time against every entry."""

    def __init__(self, prefix: str, entries: list[dict[str, Any]], declared: frozenset[str]) -> None:
        self.prefix = prefix
        self._entries: list[tuple[str, Principal]] = []
        owners: dict[str, str] = {}
        for e in entries:
            sha, who = _entry(e, declared)
            if sha in owners:  # two names for one token: which consumer a request is would depend on list order
                raise ValueError(f"the same sha256 is listed for {owners[sha]!r} and {who.name!r} in the key map")
            owners[sha] = who.name
            self._entries.append((sha, who))
        # An empty map is valid: the service starts and answers 401 to everyone (e.g. after revoking the last key).

    @classmethod
    def from_json(cls, prefix: str, raw: str, declared: frozenset[str]) -> HashMap:
        """Parse and validate a key map. Every way it can be wrong is a ValueError (not JSON, not a list of objects,
        a bad name or hash, an undeclared grant, a non-boolean `acts_for_users`), so a caller that reloads a changed
        file can keep the old map on any failure. Fields it doesn't know are ignored."""
        if len(raw) > MAX_KEYMAP_BYTES:
            raise ValueError(f"key map is over {MAX_KEYMAP_BYTES} bytes")
        try:
            entries = json.loads(raw)
        except RecursionError:
            raise ValueError("key map is nested too deeply") from None
        if not isinstance(entries, list):
            raise ValueError("key map must be a JSON list of entries")
        return cls(prefix, entries, declared)

    @property
    def names(self) -> set[str]:
        return {p.name for _, p in self._entries}

    def principal(self, token: str) -> Principal | None:
        if not token.startswith(self.prefix + "_") or len(token) > 128:
            return None
        presented = digest(token)
        found = None
        for h, p in self._entries:
            if secrets.compare_digest(h, presented):
                found = p
        return found
