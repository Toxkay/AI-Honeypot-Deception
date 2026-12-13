"""Identity matching and returner detection engine (owner: Security A).

Implements the 3-tier identity signal hierarchy from Semester 1 Plan:
- Strong: generated_credential, ssh_pubkey
- Medium: web_cookie, hassh, tls_fingerprint
- Weak: source_ip, user_agent, timing

Non-negotiable invariant: IP, User-Agent, HASSH, TLS fingerprint, web cookies
on their own, and bait_fixed passwords NEVER merge identities without a strong
signal. One strong signal plus at least one corroborating signal identifies a
returning attacker (`is_returner=True`).
"""

from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel, Field

SignalStrength = Literal["strong", "medium", "weak"]

STRONG_SIGNAL_KINDS = frozenset({"generated_credential", "ssh_pubkey"})
MEDIUM_SIGNAL_KINDS = frozenset({"web_cookie", "hassh", "tls_fingerprint"})
WEAK_SIGNAL_KINDS = frozenset({"source_ip", "user_agent", "timing"})


def signal_strength(kind: str) -> SignalStrength:
    """Return the tier strength for a named signal kind."""
    if kind in STRONG_SIGNAL_KINDS:
        return "strong"
    if kind in MEDIUM_SIGNAL_KINDS:
        return "medium"
    if kind in WEAK_SIGNAL_KINDS:
        return "weak"
    raise ValueError(f"Unknown identity signal kind: {kind!r}")


class ObservedSignals(BaseModel):
    """Tier 0 signals observed during a single HTTP fetch or login attempt."""

    source_ip: str
    ssh_pubkey_fingerprints: list[str] = Field(default_factory=list)
    web_cookie: str | None = None
    hassh: str | None = None
    tls_fingerprint: str | None = None
    user_agent: str | None = None
    timing_bucket: str | None = None


class StoredIdentityProfile(BaseModel):
    """Previously recorded signals associated with an existing identity_id."""

    identity_id: str
    kind: str
    signals: dict[str, set[str]] = Field(default_factory=dict)


class IdentityMatchResult(BaseModel):
    """Result of evaluating observed signals against candidate stored identities."""

    merged_identity_id: str | None = None
    strong_matches: list[str] = Field(default_factory=list)
    medium_matches: list[str] = Field(default_factory=list)
    weak_matches: list[str] = Field(default_factory=list)
    corroborating_signals: list[str] = Field(default_factory=list)
    is_returner: bool = False
    confidence: Literal["high", "medium", "none"] = "none"


def evaluate_identity_match(
    observed: ObservedSignals,
    candidates: Sequence[StoredIdentityProfile],
    credential_kind: str | None = None,
    matched_credential_identity_id: str | None = None,
) -> IdentityMatchResult:
    """Decide whether an attempt merges into an existing identity and flags a returner."""
    by_id = {cand.identity_id: cand for cand in candidates}
    target_id: str | None = None
    strong_matches: list[str] = []

    if credential_kind == "generated" and matched_credential_identity_id:
        target_id = matched_credential_identity_id
        strong_matches.append("generated_credential")
        target = by_id.get(target_id)
        if target is not None:
            known_keys = target.signals.get("ssh_pubkey", set())
            if any(fp in known_keys for fp in observed.ssh_pubkey_fingerprints):
                strong_matches.append("ssh_pubkey")
    elif observed.ssh_pubkey_fingerprints:
        for cand in candidates:
            known_keys = cand.signals.get("ssh_pubkey", set())
            if any(fp in known_keys for fp in observed.ssh_pubkey_fingerprints):
                target_id = cand.identity_id
                strong_matches.append("ssh_pubkey")
                break

    if target_id is None:
        # Weak/medium signals or bait_fixed alone never merge identities.
        return IdentityMatchResult(
            merged_identity_id=None,
            is_returner=False,
            confidence="none",
        )

    medium_matches: list[str] = []
    weak_matches: list[str] = []
    target = by_id.get(target_id)
    if target is not None:
        medium_checks = (
            ("web_cookie", observed.web_cookie),
            ("hassh", observed.hassh),
            ("tls_fingerprint", observed.tls_fingerprint),
        )
        for kind, value in medium_checks:
            if value and value in target.signals.get(kind, set()):
                medium_matches.append(kind)

        weak_checks = (
            ("source_ip", observed.source_ip),
            ("user_agent", observed.user_agent),
            ("timing", observed.timing_bucket),
        )
        for kind, value in weak_checks:
            if value and value in target.signals.get(kind, set()):
                weak_matches.append(kind)

    corroborating = medium_matches + weak_matches
    is_returner = bool(strong_matches) and (
        len(strong_matches) >= 2 or bool(corroborating)
    )
    confidence: Literal["high", "medium"] = "high" if is_returner else "medium"

    return IdentityMatchResult(
        merged_identity_id=target_id,
        strong_matches=strong_matches,
        medium_matches=medium_matches,
        weak_matches=weak_matches,
        corroborating_signals=corroborating,
        is_returner=is_returner,
        confidence=confidence,
    )


def observed_to_signal_tuples(
    observed: ObservedSignals,
) -> list[tuple[str, SignalStrength, str]]:
    """Flatten non-empty observed signals into (kind, strength, value) tuples."""
    tuples: list[tuple[str, SignalStrength, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(kind: str, value: str | None) -> None:
        if value and (kind, value) not in seen:
            seen.add((kind, value))
            tuples.append((kind, signal_strength(kind), value))

    for fp in observed.ssh_pubkey_fingerprints:
        _add("ssh_pubkey", fp)
    _add("web_cookie", observed.web_cookie)
    _add("hassh", observed.hassh)
    _add("tls_fingerprint", observed.tls_fingerprint)
    _add("source_ip", observed.source_ip)
    _add("user_agent", observed.user_agent)
    _add("timing", observed.timing_bucket)
    return tuples
