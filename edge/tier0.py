"""Tier 0 telemetry collector for SSH and Web proxies (owner: Security A).

Captures lightweight pre- and post-auth front-door signals:
- SSH: HASSH fingerprint from KEXINIT, client SSH banner, offered public keys.
- Web: TLS/JA3 fingerprint (header or ssl_object), User-Agent, visitor cookie.
- Behavior: credentials tried, login/command timing, and `likely_bot` heuristic.
"""

import hashlib
import threading
import time
from collections import deque
from collections.abc import Callable, Sequence

import asyncssh
from aiohttp import web
from asyncssh.packet import PacketDecodeError, SSHPacket
from pydantic import BaseModel, Field

DEFAULT_VISITOR_COOKIE_NAME = "vessara_vid"
_SSH_MSG_KEXINIT = 20


class SSHTier0Signals(BaseModel):
    """Tier 0 signals captured on an incoming SSH connection."""

    hassh: str | None = None
    hassh_algorithms: str | None = None
    client_version: str | None = None
    offered_pubkey_fingerprints: list[str] = Field(default_factory=list)


class WebTier0Signals(BaseModel):
    """Tier 0 signals captured on an incoming HTTP/HTTPS request."""

    tls_fingerprint: str | None = None
    user_agent: str | None = None
    visitor_cookie: str | None = None


class CredentialTimingSnapshot(BaseModel):
    """Timing and diversity metrics across recent credential attempts from an IP."""

    attempt_count: int
    distinct_credentials: int
    mean_interval_ms: float | None = None
    min_interval_ms: float | None = None
    likely_bot: bool = False


class CommandTimingSnapshot(BaseModel):
    """Timing metrics across commands within one interactive/exec SSH session."""

    command_count: int
    last_interval_ms: float | None = None
    mean_interval_ms: float | None = None
    likely_bot: bool = False


class Tier0Config(BaseModel):
    """Thresholds controlling behavioral timing and bot-tagging heuristics."""

    auth_window_s: float = 60.0
    bot_min_auth_attempts: int = 5
    bot_max_auth_mean_interval_ms: float = 500.0
    bot_min_commands: int = 4
    bot_max_cmd_mean_interval_ms: float = 250.0


def compute_hassh(
    kex_algs: Sequence[str],
    enc_cs: Sequence[str],
    mac_cs: Sequence[str],
    cmp_cs: Sequence[str],
) -> tuple[str, str]:
    """Compute HASSH MD5 digest and canonical algorithm string."""
    alg_str = (
        f"{','.join(kex_algs)};{','.join(enc_cs)};{','.join(mac_cs)};{','.join(cmp_cs)}"
    )
    digest = hashlib.md5(alg_str.encode("utf-8"), usedforsecurity=False).hexdigest()
    return digest, alg_str


def _parse_kexinit_namelists(payload: bytes, skip_msg_type: bool) -> tuple[str, str]:
    packet = SSHPacket(payload)
    if skip_msg_type:
        msg_type = packet.get_byte()
        if msg_type != _SSH_MSG_KEXINIT:
            raise ValueError(f"Expected SSH_MSG_KEXINIT (20), got {msg_type}")
    _ = packet.get_bytes(16)  # cookie
    kex_algs = [b.decode("ascii", errors="replace") for b in packet.get_namelist()]
    _ = packet.get_namelist()  # server_host_key_algorithms
    enc_cs = [b.decode("ascii", errors="replace") for b in packet.get_namelist()]
    _ = packet.get_namelist()  # encryption_algorithms_server_to_client
    mac_cs = [b.decode("ascii", errors="replace") for b in packet.get_namelist()]
    _ = packet.get_namelist()  # mac_algorithms_server_to_client
    cmp_cs = [b.decode("ascii", errors="replace") for b in packet.get_namelist()]
    _ = packet.get_namelist()  # compression_algorithms_server_to_client
    return compute_hassh(kex_algs, enc_cs, mac_cs, cmp_cs)


def extract_hassh_from_kexinit(payload: bytes) -> tuple[str, str] | None:
    """Parse raw SSH_MSG_KEXINIT bytes and return (hassh, algorithm_string)."""
    if len(payload) < 17:
        return None
    attempts = [True, False] if payload[0] == _SSH_MSG_KEXINIT else [False]
    for skip_msg_type in attempts:
        try:
            return _parse_kexinit_namelists(payload, skip_msg_type=skip_msg_type)
        except (PacketDecodeError, ValueError, IndexError):
            continue
    return None


def _dedupe_preserving_order(items: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    unique: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            unique.append(item)
    return unique


def extract_ssh_tier0(
    conn: asyncssh.SSHServerConnection,
    offered_pubkeys: Sequence[str] = (),
) -> SSHTier0Signals:
    """Extract HASSH, client banner, and offered pubkey fingerprints from SSH conn."""
    raw_kexinit = getattr(conn, "_client_kexinit", None)
    hassh: str | None = None
    hassh_algorithms: str | None = None
    if isinstance(raw_kexinit, (bytes, bytearray)):
        parsed = extract_hassh_from_kexinit(bytes(raw_kexinit))
        if parsed is not None:
            hassh, hassh_algorithms = parsed

    client_version_raw = conn.get_extra_info("client_version")
    client_version = str(client_version_raw) if client_version_raw else None

    return SSHTier0Signals(
        hassh=hassh,
        hassh_algorithms=hassh_algorithms,
        client_version=client_version,
        offered_pubkey_fingerprints=_dedupe_preserving_order(offered_pubkeys),
    )


def extract_web_tier0(
    request: web.Request,
    visitor_cookie_name: str = DEFAULT_VISITOR_COOKIE_NAME,
) -> WebTier0Signals:
    """Extract TLS/JA3 fingerprint, User-Agent, and visitor cookie from aiohttp Request."""
    tls_fingerprint: str | None = None
    for header_name in ("X-TLS-JA3", "X-JA3-Fingerprint", "X-JA4"):
        header_val = request.headers.get(header_name)
        if header_val:
            tls_fingerprint = header_val.strip()
            break

    if tls_fingerprint is None and request.transport is not None:
        ssl_obj = request.transport.get_extra_info("ssl_object")
        if ssl_obj is not None:
            version = (
                ssl_obj.version() if hasattr(ssl_obj, "version") else None
            ) or "unknown"
            cipher = ssl_obj.cipher() if hasattr(ssl_obj, "cipher") else None
            cipher_name = (
                cipher[0]
                if isinstance(cipher, tuple) and cipher
                else (str(cipher) if cipher else "unknown")
            )
            tls_fingerprint = f"tls:{version}:{cipher_name}"

    return WebTier0Signals(
        tls_fingerprint=tls_fingerprint,
        user_agent=request.headers.get("User-Agent"),
        visitor_cookie=request.cookies.get(visitor_cookie_name),
    )


def _interval_stats_ms(
    timestamps: Sequence[float],
) -> tuple[float | None, float | None]:
    if len(timestamps) < 2:
        return None, None
    intervals_ms = [
        max(0.0, (timestamps[i] - timestamps[i - 1]) * 1000.0)
        for i in range(1, len(timestamps))
    ]
    mean_ms = sum(intervals_ms) / len(intervals_ms)
    return mean_ms, min(intervals_ms)


class Tier0BehaviorTracker:
    """Tracks credential-spray cadence, distinct creds tried, and command timing."""

    def __init__(
        self,
        config: Tier0Config | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config or Tier0Config()
        self._clock = clock
        self._lock = threading.Lock()
        # source_ip -> deque[(ts, door, username, password)]
        self._auth_history: dict[str, deque[tuple[float, str, str, str]]] = {}
        self._ip_bot_flags: dict[str, bool] = {}
        # session_id -> list[ts]
        self._command_times: dict[str, list[float]] = {}
        self._session_bot_flags: dict[str, bool] = {}

    def record_credential_attempt(
        self,
        source_ip: str,
        door: str,
        username: str,
        password: str,
    ) -> CredentialTimingSnapshot:
        """Record a login attempt and compute cadence / likely_bot classification."""
        now = self._clock()
        cutoff = now - self._config.auth_window_s
        with self._lock:
            bucket = self._auth_history.setdefault(source_ip, deque())
            while bucket and bucket[0][0] < cutoff:
                bucket.popleft()
            bucket.append((now, door, username, password))

            timestamps = [entry[0] for entry in bucket]
            distinct = len({(entry[2], entry[3]) for entry in bucket})
            mean_ms, min_ms = _interval_stats_ms(timestamps)
            attempt_count = len(bucket)
            likely_bot = (
                attempt_count >= self._config.bot_min_auth_attempts
                and mean_ms is not None
                and mean_ms <= self._config.bot_max_auth_mean_interval_ms
            )
            if likely_bot:
                self._ip_bot_flags[source_ip] = True

            return CredentialTimingSnapshot(
                attempt_count=attempt_count,
                distinct_credentials=distinct,
                mean_interval_ms=(round(mean_ms, 2) if mean_ms is not None else None),
                min_interval_ms=(round(min_ms, 2) if min_ms is not None else None),
                likely_bot=likely_bot,
            )

    def record_command_timing(self, session_id: str) -> CommandTimingSnapshot:
        """Record one command timestamp for session_id and compute command cadence."""
        now = self._clock()
        with self._lock:
            times = self._command_times.setdefault(session_id, [])
            times.append(now)
            mean_ms, _ = _interval_stats_ms(times)
            last_ms = (
                max(0.0, (times[-1] - times[-2]) * 1000.0) if len(times) >= 2 else None
            )
            command_count = len(times)
            likely_bot = (
                command_count >= self._config.bot_min_commands
                and mean_ms is not None
                and mean_ms <= self._config.bot_max_cmd_mean_interval_ms
            )
            if likely_bot:
                self._session_bot_flags[session_id] = True

            return CommandTimingSnapshot(
                command_count=command_count,
                last_interval_ms=(round(last_ms, 2) if last_ms is not None else None),
                mean_interval_ms=(round(mean_ms, 2) if mean_ms is not None else None),
                likely_bot=likely_bot,
            )

    def get_session_likely_bot(self, session_id: str, source_ip: str) -> bool:
        """Return True if either login spray or command cadence flagged likely_bot."""
        with self._lock:
            return bool(
                self._session_bot_flags.get(session_id, False)
                or self._ip_bot_flags.get(source_ip, False)
            )

    def clear_session(self, session_id: str) -> None:
        """Forget per-session timing state after teardown."""
        with self._lock:
            self._command_times.pop(session_id, None)
            self._session_bot_flags.pop(session_id, None)
