"""Unit tests for edge/tier0.py (HASSH, Web TLS/UA extraction, behavior timing)."""

from types import SimpleNamespace

from aiohttp.test_utils import make_mocked_request
from asyncssh.packet import Byte, NameList, String

from edge.tier0 import (
    Tier0BehaviorTracker,
    Tier0Config,
    compute_hassh,
    extract_hassh_from_kexinit,
    extract_web_tier0,
)


def _build_kexinit_packet(
    kex: list[bytes],
    host_keys: list[bytes],
    enc_cs: list[bytes],
    enc_sc: list[bytes],
    mac_cs: list[bytes],
    mac_sc: list[bytes],
    cmp_cs: list[bytes],
    cmp_sc: list[bytes],
) -> bytes:
    return b"".join(
        [
            Byte(20),  # SSH_MSG_KEXINIT
            b"\x01" * 16,  # cookie
            NameList(kex),
            NameList(host_keys),
            NameList(enc_cs),
            NameList(enc_sc),
            NameList(mac_cs),
            NameList(mac_sc),
            NameList(cmp_cs),
            NameList(cmp_sc),
            NameList([]),  # languages_client_to_server
            NameList([]),  # languages_server_to_client
            Byte(0),  # first_kex_packet_follows
            String(b""),  # reserved uint32-like padding (4 bytes of 0)
        ]
    )


def test_compute_and_extract_hassh_from_kexinit() -> None:
    expected_digest, expected_str = compute_hassh(
        ["curve25519-sha256", "diffie-hellman-group14-sha256"],
        ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"],
        ["umac-128-etm@openssh.com"],
        ["none"],
    )
    assert len(expected_digest) == 32
    assert (
        expected_str == "curve25519-sha256,diffie-hellman-group14-sha256;"
        "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com;"
        "umac-128-etm@openssh.com;none"
    )

    payload = _build_kexinit_packet(
        [b"curve25519-sha256", b"diffie-hellman-group14-sha256"],
        [b"ssh-ed25519"],
        [b"chacha20-poly1305@openssh.com", b"aes256-gcm@openssh.com"],
        [b"aes256-gcm@openssh.com"],
        [b"umac-128-etm@openssh.com"],
        [b"umac-128-etm@openssh.com"],
        [b"none"],
        [b"none"],
    )
    parsed = extract_hassh_from_kexinit(payload)
    assert parsed == (expected_digest, expected_str)

    # Malformed or truncated packets return None cleanly
    assert extract_hassh_from_kexinit(b"\x14short") is None
    assert extract_hassh_from_kexinit(b"\x00" * 20) is None


def test_extract_web_tier0_headers_ssl_and_plain() -> None:
    req_header = make_mocked_request(
        "GET",
        "/.env",
        headers={
            "X-TLS-JA3": "769,47-53,0-10-11,23-24,0",
            "User-Agent": "curl/8.5.0",
            "Cookie": "vessara_vid=vid-123",
        },
    )
    sig_header = extract_web_tier0(req_header)
    assert sig_header.tls_fingerprint == "769,47-53,0-10-11,23-24,0"
    assert sig_header.user_agent == "curl/8.5.0"
    assert sig_header.visitor_cookie == "vid-123"

    # Without header and without SSL transport -> tls_fingerprint is None
    req_plain = make_mocked_request("GET", "/login", headers={"User-Agent": "Mozilla"})
    sig_plain = extract_web_tier0(req_plain)
    assert sig_plain.tls_fingerprint is None
    assert sig_plain.user_agent == "Mozilla"

    # With mock SSL object on transport -> derives TLS version + cipher fallback
    mock_ssl = SimpleNamespace(
        version=lambda: "TLSv1.3",
        cipher=lambda: ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
    )
    mock_transport = SimpleNamespace(
        get_extra_info=lambda key: mock_ssl if key == "ssl_object" else None
    )
    req_tls = make_mocked_request("GET", "/login", transport=mock_transport)
    sig_tls = extract_web_tier0(req_tls)
    assert sig_tls.tls_fingerprint == "tls:TLSv1.3:TLS_AES_256_GCM_SHA384"


def test_behavior_tracker_human_vs_bot_timing() -> None:
    now = 1000.0
    tracker = Tier0BehaviorTracker(
        config=Tier0Config(
            auth_window_s=60.0,
            bot_min_auth_attempts=5,
            bot_max_auth_mean_interval_ms=500.0,
            bot_min_commands=4,
            bot_max_cmd_mean_interval_ms=250.0,
        ),
        clock=lambda: now,
    )

    # Human typing login slowly (2s intervals) -> likely_bot False
    for idx in range(5):
        now += 2.0
        snap = tracker.record_credential_attempt("198.51.100.1", "ssh", f"u{idx}", "p")
    assert snap.attempt_count == 5
    assert snap.distinct_credentials == 5
    assert snap.mean_interval_ms == 2000.0
    assert snap.likely_bot is False

    # Bot spraying rapid logins (50ms intervals) -> likely_bot True
    for idx in range(5):
        now += 0.05
        bot_snap = tracker.record_credential_attempt(
            "198.51.100.2", "ssh", "admin", f"pw{idx}"
        )
    assert bot_snap.attempt_count == 5
    assert bot_snap.mean_interval_ms == 50.0
    assert bot_snap.likely_bot is True
    assert tracker.get_session_likely_bot("sess-any", "198.51.100.2") is True

    # Rapid command execution triggers session likely_bot; clear_session resets it
    for _ in range(4):
        now += 0.05
        cmd_snap = tracker.record_command_timing("sess-fast")
    assert cmd_snap.command_count == 4
    assert cmd_snap.likely_bot is True
    assert tracker.get_session_likely_bot("sess-fast", "198.51.100.99") is True

    tracker.clear_session("sess-fast")
    assert tracker.get_session_likely_bot("sess-fast", "198.51.100.99") is False
