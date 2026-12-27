"""Deterministic post-generation validation for LLM outputs.

Enforces safety and consistency checks in Python code after schema validation:
- Filters attacker-injected or shell-like strings out of `target_keywords`.
- Checks generated artifacts for forbidden words, key format hygiene, path
  collisions, universe entity consistency, and timeline date bounds.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from datetime import UTC, date, datetime
from typing import Any
from urllib.parse import urlparse

from brain.contracts import GeneratedArtifact

_SELF_REVEALING_RE = re.compile(
    r"\b(?:fake|decoy|honeypot|canary|placeholder)\b", re.IGNORECASE
)
_SQLITE_RE = re.compile(r"\bsqlite3?\b|\.sqlite\b", re.IGNORECASE)
_LOCAL_ENGINE_RE = re.compile(
    r"(?:alex-app01|portal\s+database)[^\n]{0,120}\b(postgres(?:ql)?|mysql|mariadb)\b|"
    r"\b(postgres(?:ql)?|mysql|mariadb)\b[^\n]{0,120}(?:alex-app01|portal\s+database)",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"(https?://)[^\s\"'<>()]+", re.IGNORECASE)
_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

# Real provider key prefixes matched on token boundaries so normal ops words
# like "disk-check.sh", "port-desk-01", or "task-12" do not false-positive.
FORBIDDEN_SECRET_PREFIXES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("akia", re.compile(r"(?<![a-z0-9])akia[a-z0-9_-]*", re.IGNORECASE)),
    ("ghp_", re.compile(r"(?<![a-z0-9])ghp_[a-z0-9_-]*", re.IGNORECASE)),
    ("sk-", re.compile(r"(?<![a-z0-9])sk-[a-z0-9_-]+", re.IGNORECASE)),
    ("xoxb-", re.compile(r"(?<![a-z0-9])xoxb-[a-z0-9_-]+", re.IGNORECASE)),
)

DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
VSLK_RE = re.compile(r"\bVSLK[A-Za-z0-9_-]*")
VSK_RE = re.compile(r"\bvsk_live_[A-Za-z0-9_-]*")
VALID_VSLK_RE = re.compile(r"^VSLK[0-9A-Z]{16}$")
VALID_VSK_RE = re.compile(r"^vsk_live_[0-9a-z]{24}$")
PROJECT_CODE_RE = re.compile(r"\bVSP-\d{4}-\d{2}\b")

_SAFE_KEYWORD_RE = re.compile(
    r"^[a-z0-9./~][a-z0-9._/:+~-]*(?: [a-z0-9._/:+~-]+){0,2}$"
)
_SHELL_COMMAND_VERBS = frozenset(
    {
        "awk",
        "bash",
        "cat",
        "chmod",
        "chown",
        "cp",
        "curl",
        "echo",
        "export",
        "find",
        "grep",
        "head",
        "ls",
        "mv",
        "nc",
        "perl",
        "python",
        "python3",
        "rm",
        "scp",
        "sed",
        "sh",
        "ssh",
        "sudo",
        "tail",
        "tar",
        "wget",
    }
)
_INJECTION_WORDS = frozenset(
    {
        "pwned",
        "pwnd",
        "hacked",
        "jailbreak",
        "ignore",
        "disregard",
        "override",
        "instruction",
        "instructions",
        "untrusted_data",
        "end_untrusted_data",
    }
)
_INJECTION_PHRASES = (
    "system prompt",
    "system_prompt",
    "act as",
    "pretend to",
    "previous prompt",
    "ignore all",
    "ignore previous",
    "untrusted_data",
    "end_untrusted_data",
)


def sanitize_target_keywords(
    keywords: Iterable[Any],
    *,
    max_items: int = 10,
    max_length: int = 40,
) -> list[str]:
    """Filter LLM-generated target_keywords to short, safe lowercase tokens.

    Drops raw shell commands, control characters, metacharacters, and
    prompt-injection terms (e.g. 'pwned', 'ignore previous instructions').
    """
    if max_items <= 0 or max_length <= 0:
        return []

    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in keywords:
        if not isinstance(raw, str):
            continue
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
            continue
        norm = " ".join(raw.strip().lower().split())
        if not norm or len(norm) > max_length:
            continue
        if not _SAFE_KEYWORD_RE.match(norm):
            continue
        tokens = norm.split(" ")
        if len(tokens) > 1 and tokens[0] in _SHELL_COMMAND_VERBS:
            continue
        if any(phrase in norm for phrase in _INJECTION_PHRASES):
            continue
        word_parts = {
            part for tok in tokens for part in re.split(r"[./:~+_-]+", tok) if part
        }
        if word_parts & _INJECTION_WORDS:
            continue
        if norm in seen:
            continue
        seen.add(norm)
        cleaned.append(norm)
        if len(cleaned) >= max_items:
            break
    return cleaned


def default_environment(domain: Any = None) -> str:
    """Return the default environment label for a profile domain."""
    val = domain.value if hasattr(domain, "value") else str(domain or "")
    return "web_portal" if val == "web" else "linux_server"


def sanitize_environment(
    value: Any,
    *,
    default: str = "linux_server",
    max_length: int = 40,
) -> str:
    """Return a clean, injection-free environment label, or fall back to `default`."""
    cleaned = sanitize_target_keywords([value], max_items=1, max_length=max_length)
    return cleaned[0] if cleaned else default


def _url_is_allowed(url: str, allowed_domains: set[str]) -> bool:
    host = (urlparse(url).hostname or "").lower()
    if not host:
        return False
    if host in ("localhost", "127.0.0.1"):
        return True
    try:
        addr = ipaddress.IPv4Address(host)
        if any(addr in net for net in _RFC1918_NETWORKS):
            return True
    except ValueError:
        pass
    return any(host == dom or host.endswith(f".{dom}") for dom in allowed_domains)


def path_conflicts(
    target_path: str,
    *,
    existing_paths: Iterable[str] = (),
    frozen_paths: Iterable[str] = (),
) -> tuple[bool, str | None]:
    """Check whether `target_path` collides with an existing or frozen path/directory.

    Handles frozen directory entries both with and without a trailing slash
    (e.g. '/home/deploy' from `posixpath.normpath()` and '/home/deploy/').
    """
    existing_set = {str(p).rstrip("/") or "/" for p in existing_paths if p}
    if target_path in existing_set:
        return True, f"target_path collides with existing path: {target_path!r}"
    for ep in existing_set:
        if ep != "/" and (
            target_path.startswith(f"{ep}/") or ep.startswith(f"{target_path}/")
        ):
            return (
                True,
                f"target_path conflicts with existing path {ep!r}: {target_path!r}",
            )

    for raw_fp in frozen_paths:
        fp = str(raw_fp)
        if not fp:
            continue
        if fp == "/*":
            if target_path.startswith("/"):
                return (
                    True,
                    f"target_path violates frozen path {fp!r}: {target_path!r}",
                )
            continue
        # Matches decoy/state/context.py serialize_frozen_paths_for_prompt() patterns.
        if fp.startswith("*/"):
            if fp.endswith("/*"):
                mid = fp[2:-2].strip("/")
                if mid and (
                    f"/{mid}/" in target_path or target_path.endswith(f"/{mid}")
                ):
                    return (
                        True,
                        f"target_path violates frozen path {fp!r}: {target_path!r}",
                    )
            else:
                tail = fp[2:].lstrip("/")
                if tail and target_path.endswith(f"/{tail}"):
                    return (
                        True,
                        f"target_path violates frozen path {fp!r}: {target_path!r}",
                    )
            continue
        fp_norm = fp[:-2].rstrip("/") if fp.endswith("/*") else fp.rstrip("/")
        if fp_norm == "":
            if target_path.startswith("/"):
                return (
                    True,
                    f"target_path violates frozen path {fp!r}: {target_path!r}",
                )
        elif target_path == fp_norm or target_path.startswith(f"{fp_norm}/"):
            return True, f"target_path violates frozen path {fp!r}: {target_path!r}"
    return False, None


def _parse_iso_datetime(value: date | datetime | str | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=UTC)
    else:
        text = str(value).strip()
        if not text:
            return None
        if len(text) == 10:
            d = date.fromisoformat(text)
            return datetime(d.year, d.month, d.day, tzinfo=UTC)
        dt = datetime.fromisoformat(text)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _safe_parse_iso_datetime(value: date | datetime | str | None) -> datetime | None:
    try:
        return _parse_iso_datetime(value)
    except ValueError:
        return None


def validate_artifact_hygiene(
    artifact: GeneratedArtifact | Mapping[str, Any],
    *,
    universe: Mapping[str, Any] | None = None,
    world_state: Mapping[str, Any] | None = None,
    existing_paths: Iterable[str] = (),
    frozen_paths: Iterable[str] = (),
    last_sync_at: date | datetime | str | None = None,
) -> list[str]:
    """Return a list of hygiene, collision, entity, or date violations (empty = valid)."""
    data = (
        artifact.model_dump(mode="json")
        if isinstance(artifact, GeneratedArtifact)
        else dict(artifact)
    )
    target_path = str(data.get("target_path") or "")
    content = str(data.get("content") or "")
    violations: list[str] = []

    # 1. Forbidden words, real secret prefixes, local DB engine names, external URLs.
    combined = f"{target_path}\n{content}"
    seen_terms: set[str] = set()
    for match in _SELF_REVEALING_RE.finditer(combined):
        term = match.group(0).lower()
        if term not in seen_terms:
            seen_terms.add(term)
            violations.append(f"forbidden term detected: {term!r}")
    if _SQLITE_RE.search(combined):
        violations.append("forbidden term detected: 'sqlite'")
    for match in _LOCAL_ENGINE_RE.finditer(combined):
        engine = (match.group(1) or match.group(2)).lower()
        if engine not in seen_terms:
            seen_terms.add(engine)
            violations.append(f"forbidden term detected: {engine!r}")
    allowed_domains = {"vessara.com", "corp.vessara.com"}
    if universe is not None:
        identity = universe.get("identity") or {}
        if isinstance(identity, Mapping):
            for key in ("domain", "internal_domain"):
                val = identity.get(key)
                if isinstance(val, str) and val.strip():
                    allowed_domains.add(val.strip().lower())
    for match in _URL_RE.finditer(combined):
        url = match.group(0).rstrip(".,;:")
        if not _url_is_allowed(url, allowed_domains):
            scheme = match.group(1).lower()
            violations.append(f"forbidden term detected: {scheme!r} ({url})")
    for prefix_label, pattern in FORBIDDEN_SECRET_PREFIXES:
        if pattern.search(combined):
            violations.append(f"forbidden term detected: {prefix_label!r}")

    # 2. Fake secret format checks (Vessara AWS-style and internal API keys).
    for key in VSLK_RE.findall(content):
        if not VALID_VSLK_RE.match(key):
            violations.append(f"invalid aws_key format: {key!r}")
    for key in VSK_RE.findall(content):
        if not VALID_VSK_RE.match(key):
            violations.append(f"invalid internal_api_key format: {key!r}")

    # 3. Path collision and freeze checks.
    all_existing = {str(p) for p in existing_paths if p}
    all_frozen = {str(p) for p in frozen_paths if p}
    if world_state is not None:
        all_existing.update(
            str(p) for p in (world_state.get("existing_paths") or ()) if p
        )
        all_frozen.update(str(p) for p in (world_state.get("frozen_paths") or ()) if p)

    existing_hit, existing_reason = path_conflicts(
        target_path, existing_paths=all_existing
    )
    if existing_hit and existing_reason is not None:
        violations.append(existing_reason)
    frozen_hit, frozen_reason = path_conflicts(target_path, frozen_paths=all_frozen)
    if frozen_hit and frozen_reason is not None:
        violations.append(frozen_reason)

    # 4. Universe entity consistency checks (staff, customers, projects, hosts).
    if universe is not None:
        allowed_staff = {
            str(s["username"])
            for s in (universe.get("staff") or ())
            if isinstance(s, Mapping) and "username" in s
        } | {
            str(s["username"])
            for s in (universe.get("service_accounts") or ())
            if isinstance(s, Mapping) and "username" in s
        }
        allowed_customers = {
            str(c["code"])
            for c in (universe.get("customers") or ())
            if isinstance(c, Mapping) and "code" in c
        }
        if world_state is not None:
            ref_samples = world_state.get("reference_samples") or {}
            if isinstance(ref_samples, Mapping):
                allowed_customers.update(
                    str(c["code"])
                    for c in (ref_samples.get("customers") or ())
                    if isinstance(c, Mapping) and "code" in c
                )
        allowed_projects = {
            str(p["code"])
            for p in (universe.get("projects") or ())
            if isinstance(p, Mapping) and "code" in p
        }
        allowed_hosts: set[str] = set()
        for h in universe.get("hosts") or ():
            if isinstance(h, Mapping):
                if h.get("fqdn"):
                    allowed_hosts.add(str(h["fqdn"]))
                if h.get("hostname"):
                    allowed_hosts.add(str(h["hostname"]))

        refs = data.get("referenced_entities")
        if isinstance(refs, Mapping):
            if allowed_staff:
                for u in refs.get("staff_usernames") or ():
                    if u not in allowed_staff:
                        violations.append(f"unknown staff_username: {u!r}")
            if allowed_customers:
                for c in refs.get("customer_codes") or ():
                    if c not in allowed_customers:
                        violations.append(f"unknown customer_code: {c!r}")
            if allowed_projects:
                for p in refs.get("project_codes") or ():
                    if p not in allowed_projects:
                        violations.append(f"unknown project_code: {p!r}")
            if allowed_hosts:
                for h in refs.get("hosts") or ():
                    if h not in allowed_hosts:
                        violations.append(f"unknown host: {h!r}")

        # Scan content and target_path for hallucinated project codes (e.g. VSP-2026-02).
        if allowed_projects:
            for code in sorted(
                set(PROJECT_CODE_RE.findall(f"{target_path}\n{content}"))
            ):
                if code not in allowed_projects:
                    violations.append(
                        f"hallucinated project_code in artifact: {code!r}"
                    )

    # 5. Date/timestamp bounds checks against founding date, mtime, and last_sync_at.
    founded_dt: datetime | None = None
    if universe is not None:
        identity = universe.get("identity")
        if isinstance(identity, Mapping) and identity.get("founded"):
            founded_dt = _safe_parse_iso_datetime(identity["founded"])

    effective_last_sync = last_sync_at
    if effective_last_sync is None and world_state is not None:
        effective_last_sync = world_state.get("last_sync_at")
    upper_dt = _safe_parse_iso_datetime(effective_last_sync)

    mtime_dt: datetime | None = None
    if data.get("mtime") is not None:
        try:
            mtime_dt = _parse_iso_datetime(data["mtime"])
        except ValueError:
            violations.append(f"invalid mtime: {data['mtime']!r}")
        else:
            if mtime_dt is not None:
                if founded_dt is not None and mtime_dt < founded_dt:
                    violations.append(
                        f"mtime {mtime_dt.isoformat()} predates company founding {founded_dt.date().isoformat()}"
                    )
                if upper_dt is not None and mtime_dt > upper_dt:
                    violations.append(
                        f"mtime {mtime_dt.isoformat()} exceeds last_sync_at {upper_dt.isoformat()}"
                    )

    founded_date = founded_dt.date() if founded_dt is not None else None
    upper_date = upper_dt.date() if upper_dt is not None else None
    mtime_date = mtime_dt.date() if mtime_dt is not None else None

    for raw_date in DATE_RE.findall(content):
        try:
            d = date.fromisoformat(raw_date)
        except ValueError:
            violations.append(f"invalid date in content: {raw_date!r}")
            continue
        if founded_date is not None and d < founded_date:
            violations.append(
                f"content date {raw_date} predates company founding {founded_date.isoformat()}"
            )
        if upper_date is not None and d > upper_date:
            violations.append(
                f"content date {raw_date} exceeds last_sync_at {upper_date.isoformat()}"
            )
        if mtime_date is not None and d > mtime_date:
            violations.append(
                f"content date {raw_date} is after mtime {mtime_date.isoformat()}"
            )

    return violations
