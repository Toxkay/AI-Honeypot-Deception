"""Freeze-rule evaluator combining Security D's ``seen_ledger`` with ``observables.py``.

Determines which container file paths, directories, relative suffixes, and
portal database scopes are frozen for a given attacker identity.
"""

from __future__ import annotations

import posixpath
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from decoy.app.observables import resolve_observation
from decoy.injector.models import FreezeState, FrozenDbScope, SeenLedgerEntry

_GLOB_CHARS = frozenset({"*", "?", "["})


def _has_glob(path: str) -> bool:
    return any(ch in _GLOB_CHARS for ch in path)


def _strip_parent_hops(path: str) -> str:
    norm = posixpath.normpath(path)
    parts = [p for p in norm.split("/") if p and p != "."]
    while parts and parts[0] == "..":
        parts.pop(0)
    return "/".join(parts)


def _handle_ssh_read(
    entry: SeenLedgerEntry,
    *,
    login_user: str | None,
    frozen_paths: set[str],
    frozen_dirs: set[str],
    frozen_suffixes: set[str],
) -> None:
    if entry.abs_path:
        norm = posixpath.normpath(entry.abs_path)
        if _has_glob(norm):
            frozen_dirs.add(posixpath.dirname(norm))
        else:
            frozen_paths.add(norm)
        return

    raw = entry.path.strip()
    if not raw:
        return

    if raw.startswith("/"):
        norm = posixpath.normpath(raw)
        if _has_glob(norm):
            frozen_dirs.add(posixpath.dirname(norm))
        else:
            frozen_paths.add(norm)
        return

    if raw == "~" or raw.startswith("~/"):
        rest = raw[2:] if raw.startswith("~/") else ""
        tail = _strip_parent_hops(rest) if rest else ""
        if not tail:
            if login_user:
                frozen_dirs.add(f"/home/{login_user}")
            else:
                frozen_dirs.add("/home")
            return
        if _has_glob(tail):
            parent = posixpath.dirname(tail)
            if login_user:
                target_dir = (
                    f"/home/{login_user}/{parent}" if parent else f"/home/{login_user}"
                )
                frozen_dirs.add(posixpath.normpath(target_dir))
            else:
                frozen_dirs.add("/home")
            return
        if login_user:
            frozen_paths.add(posixpath.normpath(f"/home/{login_user}/{tail}"))
        else:
            frozen_suffixes.add(tail)
        return

    if raw.startswith("~"):
        user, _, rest = raw[1:].partition("/")
        tail = _strip_parent_hops(rest) if rest else ""
        if user and tail:
            if _has_glob(tail):
                parent = posixpath.dirname(tail)
                target_dir = f"/home/{user}/{parent}" if parent else f"/home/{user}"
                frozen_dirs.add(posixpath.normpath(target_dir))
            else:
                frozen_paths.add(posixpath.normpath(f"/home/{user}/{tail}"))
        elif user:
            frozen_dirs.add(f"/home/{user}")
        return

    tail = _strip_parent_hops(raw)
    if not tail:
        return
    if _has_glob(tail):
        parent = posixpath.dirname(tail)
        if parent:
            frozen_suffixes.add(f"{parent}/")
        elif login_user:
            frozen_dirs.add(f"/home/{login_user}")
        else:
            frozen_dirs.add("/home")
        return
    frozen_suffixes.add(tail)


def _handle_ssh_listed(
    entry: SeenLedgerEntry,
    *,
    login_user: str | None,
    frozen_dirs: set[str],
    frozen_suffixes: set[str],
) -> None:
    if entry.abs_path:
        norm = posixpath.normpath(entry.abs_path)
        frozen_dirs.add(posixpath.dirname(norm) if _has_glob(norm) else norm)
        return

    raw = entry.path.strip()
    if not raw or raw in (".", "./"):
        frozen_dirs.add(f"/home/{login_user}" if login_user else "/home")
        return

    if raw.startswith("/"):
        norm = posixpath.normpath(raw)
        frozen_dirs.add(posixpath.dirname(norm) if _has_glob(norm) else norm)
        return

    if raw in ("~", "~/") or raw.startswith("~/"):
        rest = raw[2:] if raw.startswith("~/") else ""
        tail = _strip_parent_hops(rest) if rest else ""
        if not tail:
            frozen_dirs.add(f"/home/{login_user}" if login_user else "/home")
            return
        if _has_glob(tail):
            tail = posixpath.dirname(tail)
        if login_user:
            target = f"/home/{login_user}/{tail}" if tail else f"/home/{login_user}"
            frozen_dirs.add(posixpath.normpath(target))
        elif tail:
            frozen_suffixes.add(f"{tail}/")
        else:
            frozen_dirs.add("/home")
        return

    if raw.startswith("~"):
        user, _, rest = raw[1:].partition("/")
        tail = _strip_parent_hops(rest) if rest else ""
        if _has_glob(tail):
            tail = posixpath.dirname(tail)
        if user:
            target = f"/home/{user}/{tail}" if tail else f"/home/{user}"
            frozen_dirs.add(posixpath.normpath(target))
        return

    tail = _strip_parent_hops(raw)
    if _has_glob(tail):
        tail = posixpath.dirname(tail)
    if not tail:
        frozen_dirs.add(f"/home/{login_user}" if login_user else "/home")
        return
    frozen_suffixes.add(f"{tail}/")
    if login_user:
        frozen_dirs.add(posixpath.normpath(f"/home/{login_user}/{tail}"))


def evaluate_freeze_state(
    entries: Sequence[SeenLedgerEntry],
    *,
    login_user: str | None = None,
    entity_ids_resolver: Callable[[SeenLedgerEntry], Mapping[str, Any] | None]
    | None = None,
) -> FreezeState:
    """Compute file and DB freeze state from ``seen_ledger`` observations.

    Unauthenticated redirects (``302 -> /login``) never freeze any table or path.
    Unresolved ``~`` and relative SSH paths fail closed conservatively.
    """
    frozen_paths: set[str] = set()
    frozen_dirs: set[str] = set()
    frozen_suffixes: set[str] = set()
    frozen_web_paths: set[str] = set()
    db_scopes: list[FrozenDbScope] = []
    seen_db_scope_keys: set[tuple[str, str, str | None, str | int | None]] = set()
    whole_datastore_frozen = False

    def _add_db_scope(scope: FrozenDbScope) -> None:
        dedupe = (scope.table, scope.scope, scope.column, scope.key)
        if dedupe not in seen_db_scope_keys:
            seen_db_scope_keys.add(dedupe)
            db_scopes.append(scope)

    for entry in entries:
        if entry.kind == "ssh_read":
            _handle_ssh_read(
                entry,
                login_user=login_user,
                frozen_paths=frozen_paths,
                frozen_dirs=frozen_dirs,
                frozen_suffixes=frozen_suffixes,
            )
            continue

        if entry.kind == "ssh_listed":
            _handle_ssh_listed(
                entry,
                login_user=login_user,
                frozen_dirs=frozen_dirs,
                frozen_suffixes=frozen_suffixes,
            )
            continue

        if entry.kind == "web_page":
            entity_ids = (
                entity_ids_resolver(entry) if entity_ids_resolver is not None else None
            )
            obs = resolve_observation(
                method=entry.method or "GET",
                path=entry.path,
                query=entry.query,
                status_code=(
                    entry.status_code if entry.status_code is not None else 200
                ),
                redirect_location=entry.redirect_location,
                entity_ids=entity_ids,
            )

            if obs.is_redirect:
                continue

            if obs.is_not_found:
                clean_web_path = entry.path.split("?", 1)[0]
                if clean_web_path.startswith("/"):
                    frozen_web_paths.add(posixpath.normpath(clean_web_path))

            if obs.freeze_whole_datastore:
                whole_datastore_frozen = True

            for unit in obs.freeze_units:
                if unit.kind == "whole_datastore":
                    whole_datastore_frozen = True
                    _add_db_scope(
                        FrozenDbScope(
                            table="*",
                            scope="whole_datastore",
                            key=None,
                            reason=f"non-plain query on {entry.path}",
                        )
                    )
                else:
                    reason = (
                        f"detail 404 on {entry.path}"
                        if unit.kind == "absent_row"
                        else f"observed {obs.route_name or entry.path}"
                    )
                    _add_db_scope(
                        FrozenDbScope(
                            table=unit.table or "*",
                            scope=unit.kind,
                            key=unit.value,
                            reason=reason,
                            column=unit.column,
                        )
                    )

    return FreezeState(
        frozen_paths=frozenset(frozen_paths),
        frozen_dirs=frozenset(frozen_dirs),
        frozen_suffixes=frozenset(frozen_suffixes),
        frozen_db_scopes=tuple(db_scopes),
        whole_datastore_frozen=whole_datastore_frozen,
        frozen_web_paths=frozenset(frozen_web_paths),
    )


def is_web_path_frozen(
    freeze_state: FreezeState, web_path: str
) -> tuple[bool, str | None]:
    """Return ``(True, reason)`` if an HTTP URL path was previously observed as 404."""
    clean = web_path.split("?", 1)[0]
    norm = posixpath.normpath(clean) if clean.startswith("/") else clean
    if norm in freeze_state.frozen_web_paths:
        return True, f"web path already observed as 404: {norm}"
    return False, None


def is_file_path_frozen(
    freeze_state: FreezeState, target_path: str
) -> tuple[bool, str | None]:
    """Return ``(True, reason)`` if ``target_path`` is frozen against injection."""
    norm = posixpath.normpath(target_path)

    if norm in freeze_state.frozen_paths:
        return True, f"path already observed: {norm}"

    for listed_dir in sorted(freeze_state.frozen_dirs):
        if listed_dir == "/" or norm == listed_dir or norm.startswith(listed_dir + "/"):
            return True, f"directory already listed: {listed_dir}"

    for suffix in sorted(freeze_state.frozen_suffixes):
        if suffix.endswith("/"):
            dir_tail = suffix.rstrip("/")
            if f"/{dir_tail}/" in norm or norm.endswith(f"/{dir_tail}"):
                return True, f"relative directory already listed: {dir_tail}"
        else:
            clean_suffix = suffix.lstrip("/")
            if norm.endswith(f"/{clean_suffix}"):
                return True, f"relative path suffix already read: {clean_suffix}"

    if norm.startswith("/var/www/") and freeze_state.frozen_web_paths:
        candidates: list[str] = []
        if norm.startswith("/var/www/html/"):
            candidates.append(posixpath.normpath(norm[len("/var/www/html") :]))
        candidates.append(posixpath.normpath(norm[len("/var/www") :]))
        for web_path in candidates:
            if web_path in freeze_state.frozen_web_paths:
                return True, f"web path already observed as 404: {web_path}"

    return False, None


def is_db_insert_frozen(
    freeze_state: FreezeState,
    table_name: str,
    *,
    pk_int: int | None = None,
    unique_key: str | None = None,
    fk_refs: Mapping[str, Any] | None = None,
) -> tuple[bool, str | None]:
    """Return ``(True, reason)`` if inserting into ``table_name`` violates freeze."""
    if freeze_state.whole_datastore_frozen:
        return True, "whole datastore is frozen"

    for scope in freeze_state.frozen_db_scopes:
        if scope.scope == "whole_datastore":
            return True, scope.reason or "whole datastore is frozen"
        if scope.table != table_name:
            continue

        if scope.scope == "table":
            return True, scope.reason or f"table {table_name!r} is frozen"

        if scope.scope == "absent_row":
            if unique_key is not None and str(scope.key) == str(unique_key):
                return (
                    True,
                    scope.reason
                    or f"absent key {unique_key!r} on {table_name!r} is frozen",
                )
            if (
                pk_int is not None
                and scope.column == "id"
                and str(scope.key) == str(pk_int)
            ):
                return (
                    True,
                    scope.reason or f"absent pk {pk_int} on {table_name!r} is frozen",
                )

        if scope.scope == "row":
            if (
                pk_int is not None
                and scope.column in (None, "id")
                and str(scope.key) == str(pk_int)
            ):
                return (
                    True,
                    scope.reason or f"row pk {pk_int} on {table_name!r} is frozen",
                )
            if unique_key is not None and str(scope.key) == str(unique_key):
                return (
                    True,
                    scope.reason or f"row {unique_key!r} on {table_name!r} is frozen",
                )

        if scope.scope == "slice":
            if fk_refs is None:
                return (
                    True,
                    scope.reason
                    or (
                        f"slice ({table_name}, {scope.column}={scope.key}) is frozen "
                        "and fk_refs were not provided"
                    ),
                )
            if (
                scope.column is not None
                and scope.column in fk_refs
                and str(fk_refs[scope.column]) == str(scope.key)
            ):
                return (
                    True,
                    scope.reason
                    or f"slice ({table_name}, {scope.column}={scope.key}) is frozen",
                )

    return False, None
