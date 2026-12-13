"""Unit tests for edge/identity.py strong/medium/weak identity matching rules."""

from edge.identity import (
    ObservedSignals,
    StoredIdentityProfile,
    evaluate_identity_match,
    observed_to_signal_tuples,
    signal_strength,
)


def test_signal_strength_tiers() -> None:
    assert signal_strength("generated_credential") == "strong"
    assert signal_strength("ssh_pubkey") == "strong"
    assert signal_strength("web_cookie") == "medium"
    assert signal_strength("hassh") == "medium"
    assert signal_strength("tls_fingerprint") == "medium"
    assert signal_strength("source_ip") == "weak"
    assert signal_strength("user_agent") == "weak"
    assert signal_strength("timing") == "weak"


def test_generated_credential_with_corroboration_flags_returner() -> None:
    stored = StoredIdentityProfile(
        identity_id="id-100",
        kind="generated",
        signals={
            "source_ip": {"203.0.113.10"},
            "web_cookie": {"vid-abc"},
        },
    )
    observed = ObservedSignals(
        source_ip="203.0.113.10",
        hassh="deadbeef" * 4,
    )
    res = evaluate_identity_match(
        observed=observed,
        candidates=[stored],
        credential_kind="generated",
        matched_credential_identity_id="id-100",
    )
    assert res.merged_identity_id == "id-100"
    assert res.strong_matches == ["generated_credential"]
    assert res.weak_matches == ["source_ip"]
    assert res.corroborating_signals == ["source_ip"]
    assert res.is_returner is True
    assert res.confidence == "high"


def test_generated_credential_without_corroboration_merges_but_not_returner() -> None:
    stored = StoredIdentityProfile(
        identity_id="id-101",
        kind="generated",
        signals={"source_ip": {"203.0.113.10"}, "web_cookie": {"vid-abc"}},
    )
    observed = ObservedSignals(source_ip="198.51.100.44", hassh="cafe" * 8)
    res = evaluate_identity_match(
        observed=observed,
        candidates=[stored],
        credential_kind="generated",
        matched_credential_identity_id="id-101",
    )
    assert res.merged_identity_id == "id-101"
    assert res.strong_matches == ["generated_credential"]
    assert res.corroborating_signals == []
    assert res.is_returner is False
    assert res.confidence == "medium"


def test_weak_and_medium_signals_and_bait_fixed_never_merge_alone() -> None:
    stored = StoredIdentityProfile(
        identity_id="id-bait-1",
        kind="bait_fixed",
        signals={
            "source_ip": {"203.0.113.55"},
            "user_agent": {"Mozilla/5.0"},
            "hassh": {"a" * 32},
            "tls_fingerprint": {"ja3-xyz"},
            "web_cookie": {"vid-same"},
            "timing": {"interactive"},
        },
    )
    observed = ObservedSignals(
        source_ip="203.0.113.55",
        user_agent="Mozilla/5.0",
        hassh="a" * 32,
        tls_fingerprint="ja3-xyz",
        web_cookie="vid-same",
        timing_bucket="interactive",
    )
    res = evaluate_identity_match(
        observed=observed,
        candidates=[stored],
        credential_kind="bait_fixed",
    )
    assert res.merged_identity_id is None
    assert res.strong_matches == []
    assert res.is_returner is False
    assert res.confidence == "none"


def test_ssh_pubkey_strong_signal_merges_and_corroborates() -> None:
    stored = StoredIdentityProfile(
        identity_id="id-ssh-1",
        kind="bait_fixed",
        signals={
            "ssh_pubkey": {"SHA256:key123"},
            "hassh": {"b" * 32},
        },
    )
    observed = ObservedSignals(
        source_ip="192.0.2.88",
        ssh_pubkey_fingerprints=["SHA256:key123"],
        hassh="b" * 32,
    )
    res = evaluate_identity_match(
        observed=observed,
        candidates=[stored],
        credential_kind="bait_fixed",
    )
    assert res.merged_identity_id == "id-ssh-1"
    assert res.strong_matches == ["ssh_pubkey"]
    assert res.medium_matches == ["hassh"]
    assert res.is_returner is True
    assert res.confidence == "high"

    tuples = observed_to_signal_tuples(observed)
    assert ("ssh_pubkey", "strong", "SHA256:key123") in tuples
    assert ("hassh", "medium", "b" * 32) in tuples
    assert ("source_ip", "weak", "192.0.2.88") in tuples
