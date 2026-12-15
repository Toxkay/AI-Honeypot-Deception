"""AsyncSSH terminate-and-reoriginate Edge proxy (owner: Security A).

Terminates attacker SSH connections with one fixed persistent host key and
banner, checks credentials via Gate (gate.yaml + Registry + Controller), and
re-originates allowed sessions to the allocated Incus container using the
proxy's internal Ed25519 key.
"""

import asyncio
import contextlib
import logging
import os
import re
import signal
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from uuid import uuid4

import asyncssh
import httpx

from common.events import Door, Event, EventType
from edge.brain_guard import BrainHealthConfig, BrainHealthMonitor, BrainProbeFn
from edge.events import (
    AsyncEventPublisher,
    build_async_publisher_from_env,
    safe_publish,
)
from edge.gate import Gate, GateDecision, build_default_gate, check_gate
from edge.tier0 import Tier0BehaviorTracker, extract_ssh_tier0

logger = logging.getLogger(__name__)

DEFAULT_SERVER_BANNER = "OpenSSH_9.2p1 Debian-2+deb12u3"
DEFAULT_HOST_KEY_PATH = (
    Path(__file__).resolve().parent / "keys" / "ssh_host_ed25519_key"
)
DEFAULT_CLIENT_KEY_PATH = (
    Path(__file__).resolve().parent / "keys" / "proxy_client_ed25519_key"
)

_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_RELAY_CHUNK_BYTES = 4096


def load_or_create_host_key(path: Path) -> asyncssh.SSHKey:
    """Load a persistent Ed25519 SSH host key, creating it with 0600 mode if absent."""
    if path.exists():
        return asyncssh.read_private_key(str(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    key = asyncssh.generate_private_key("ssh-ed25519")
    path.write_bytes(key.export_private_key())
    path.chmod(0o600)
    return key


def load_client_key(key: asyncssh.SSHKey | str | Path) -> asyncssh.SSHKey:
    """Return an asyncssh.SSHKey from an existing key object or private key path."""
    if isinstance(key, asyncssh.SSHKey):
        return key
    return asyncssh.read_private_key(str(key))


@dataclass
class SSHProxyConfig:
    """Runtime configuration for the Edge AsyncSSH proxy."""

    host: str = "0.0.0.0"
    port: int = 2222
    server_host_key: asyncssh.SSHKey | Path = DEFAULT_HOST_KEY_PATH
    proxy_client_key: asyncssh.SSHKey | Path = DEFAULT_CLIENT_KEY_PATH
    server_version: str = DEFAULT_SERVER_BANNER
    idle_timeout_override_s: float | None = None
    hard_cap_override_s: float | None = None
    upstream_connect_timeout_s: float = 10.0
    brain_health_url: str | None = None
    brain_check_interval_s: float = 5.0
    brain_failure_threshold: int = 3


@dataclass
class _SSHSessionState:
    session_id: str
    source_ip: str
    username: str
    decision: GateDecision
    started_at: float
    last_activity: float
    upstream_conn: asyncssh.SSHClientConnection | None = None
    end_reason: str = "client_disconnect"
    torn_down: bool = False
    teardown_lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class ShellCommandBuffer:
    """Extracts typed shell commands from raw interactive PTY stdin bytes."""

    def __init__(self) -> None:
        self._buf: list[str] = []
        self._pending_cr = False

    def feed(self, data: bytes) -> list[str]:
        """Consume a stdin chunk and return any completed non-empty command lines."""
        text = _ANSI_CSI_RE.sub("", data.decode("utf-8", errors="replace"))
        commands: list[str] = []

        for ch in text:
            if ch == "\n" and self._pending_cr:
                self._pending_cr = False
                continue
            self._pending_cr = False

            if ch in ("\r", "\n"):
                if ch == "\r":
                    self._pending_cr = True
                cmd = "".join(self._buf).strip()
                self._buf.clear()
                if cmd:
                    commands.append(cmd)
            elif ch in ("\x7f", "\x08"):
                if self._buf:
                    self._buf.pop()
            elif ch in ("\x03", "\x15"):
                self._buf.clear()
            elif ch >= " " or ch == "\t":
                self._buf.append(ch)

        return commands


async def teardown_ssh_state(
    state: _SSHSessionState,
    gate: Gate,
    publisher: AsyncEventPublisher | None = None,
    behavior_tracker: Tier0BehaviorTracker | None = None,
    on_done: Callable[[str], None] | None = None,
) -> None:
    """Idempotently close upstream SSH and tear down container/identity via Gate."""
    async with state.teardown_lock:
        if state.torn_down:
            return
        state.torn_down = True

        try:
            if state.upstream_conn is not None:
                with contextlib.suppress(Exception):
                    state.upstream_conn.close()

            container = state.decision.container
            identity_id = state.decision.identity_id
            if container is not None and identity_id is not None:
                try:
                    await asyncio.to_thread(
                        gate.end_session,
                        state.session_id,
                        container.container_id,
                        identity_id,
                    )
                except (httpx.HTTPError, OSError, RuntimeError, ValueError) as exc:
                    logger.warning(
                        "SSH teardown failed for session %s container %s: %s",
                        state.session_id,
                        container.container_id,
                        exc,
                    )
            else:
                gate.release_session(state.session_id)

            likely_bot = (
                behavior_tracker.get_session_likely_bot(
                    state.session_id, state.source_ip
                )
                if behavior_tracker is not None
                else False
            )
            if behavior_tracker is not None:
                behavior_tracker.clear_session(state.session_id)

            duration_s = round(max(0.0, time.monotonic() - state.started_at), 3)
            await safe_publish(
                publisher,
                Event(
                    session_id=state.session_id,
                    identity_id=identity_id,
                    door=Door.SSH,
                    type=EventType.SESSION_ENDED,
                    payload={
                        "reason": state.end_reason,
                        "duration_s": duration_s,
                        "likely_bot": likely_bot,
                    },
                ),
            )
        finally:
            if on_done is not None:
                on_done(state.session_id)


class SSHProxyHandle:
    """Running Edge SSH proxy server handle with teardown tracking."""

    def __init__(
        self,
        server: asyncssh.SSHAcceptor,
        host_key: asyncssh.SSHKey,
        teardown_tasks: set[asyncio.Task[None]],
        active_states: dict[str, tuple[_SSHSessionState, asyncssh.SSHServerConnection]],
        all_torn_down: asyncio.Event,
        schedule_teardown: Callable[[_SSHSessionState], None],
    ) -> None:
        self.server = server
        self.host_key = host_key
        self._teardown_tasks = teardown_tasks
        self._active_states = active_states
        self._all_torn_down = all_torn_down
        self._schedule_teardown = schedule_teardown
        self._brain_monitor: BrainHealthMonitor | None = None
        self.port = int(server.sockets[0].getsockname()[1])

    def attach_brain_monitor(self, monitor: BrainHealthMonitor) -> None:
        """Attach an active BrainHealthMonitor so close() stops it cleanly."""
        self._brain_monitor = monitor

    async def terminate_session(
        self, session_id: str, reason: str = "brain_error"
    ) -> bool:
        """Close and tear down a single active SSH session with the given reason."""
        entry = self._active_states.get(session_id)
        if entry is None:
            return False
        state, conn = entry
        state.end_reason = reason
        if state.upstream_conn is not None:
            with contextlib.suppress(Exception):
                state.upstream_conn.close()
        with contextlib.suppress(Exception):
            conn.close()
        self._schedule_teardown(state)
        await self.wait_teardowns()
        return True

    async def terminate_all_sessions(self, reason: str = "brain_error") -> int:
        """Close and tear down all active SSH sessions with the given reason."""
        entries = list(self._active_states.values())
        if not entries:
            return 0
        for state, conn in entries:
            state.end_reason = reason
            if state.upstream_conn is not None:
                with contextlib.suppress(Exception):
                    state.upstream_conn.close()
            with contextlib.suppress(Exception):
                conn.close()
            self._schedule_teardown(state)
        await self.wait_teardowns()
        return len(entries)

    async def wait_teardowns(self, timeout: float = 5.0) -> None:
        """Wait for all active sessions to finish disconnecting and tearing down."""
        await asyncio.wait_for(self._all_torn_down.wait(), timeout=timeout)
        while self._teardown_tasks:
            pending = [t for t in self._teardown_tasks if not t.done()]
            if not pending:
                await asyncio.sleep(0)
                if all(t.done() for t in self._teardown_tasks):
                    break
                continue
            await asyncio.gather(*pending, return_exceptions=True)

    async def close(self) -> None:
        """Stop monitor, stop accepting connections, close open sessions, and drain."""
        if self._brain_monitor is not None:
            await self._brain_monitor.stop()
        for _, conn in list(self._active_states.values()):
            with contextlib.suppress(Exception):
                conn.close()
        self.server.close()
        await self.server.wait_closed()
        await self.wait_teardowns()


async def _pipe_stream(
    reader: asyncssh.SSHReader[bytes],
    writer: asyncssh.SSHWriter[bytes],
    on_chunk: Callable[[bytes], Awaitable[None]] | None = None,
    send_eof_on_done: bool = False,
) -> None:
    """Copy bytes from an AsyncSSH reader to writer until EOF or stream close."""
    try:
        while True:
            chunk = await reader.read(_RELAY_CHUNK_BYTES)
            if not chunk:
                break
            if on_chunk is not None:
                await on_chunk(chunk)
            writer.write(chunk)
            await writer.drain()
    except (asyncssh.Error, OSError, BrokenPipeError):
        return
    finally:
        if send_eof_on_done:
            with contextlib.suppress(asyncssh.Error, OSError):
                if not writer.is_closing():
                    writer.write_eof()


async def _watch_timeouts(
    state: _SSHSessionState,
    idle_timeout_s: float,
    hard_cap_s: float,
    client_conn: asyncssh.SSHServerConnection,
    upstream_conn: asyncssh.SSHClientConnection,
) -> str:
    """Monitor idle and hard-cap deadlines; close connections when exceeded."""
    poll_interval = min(1.0, max(0.02, min(idle_timeout_s, hard_cap_s) / 4))
    while True:
        await asyncio.sleep(poll_interval)
        now = time.monotonic()
        if now - state.started_at >= hard_cap_s:
            reason = "hard_cap"
            break
        if now - state.last_activity >= idle_timeout_s:
            reason = "idle_timeout"
            break

    state.end_reason = reason
    with contextlib.suppress(Exception):
        upstream_conn.close()
    with contextlib.suppress(Exception):
        client_conn.close()
    return reason


async def start_ssh_proxy(
    gate: Gate,
    config: SSHProxyConfig,
    publisher: AsyncEventPublisher | None = None,
    behavior_tracker: Tier0BehaviorTracker | None = None,
    brain_probe: BrainProbeFn | None = None,
) -> SSHProxyHandle:
    """Start the Edge AsyncSSH proxy server and return its handle."""
    host_key = (
        config.server_host_key
        if isinstance(config.server_host_key, asyncssh.SSHKey)
        else load_or_create_host_key(config.server_host_key)
    )
    client_key = load_client_key(config.proxy_client_key)
    tracker = behavior_tracker or Tier0BehaviorTracker()
    teardown_tasks: set[asyncio.Task[None]] = set()
    active_states: dict[str, tuple[_SSHSessionState, asyncssh.SSHServerConnection]] = {}
    all_torn_down = asyncio.Event()
    all_torn_down.set()

    def _on_teardown_done(session_id: str) -> None:
        active_states.pop(session_id, None)
        if not active_states:
            all_torn_down.set()

    def _schedule_teardown(state: _SSHSessionState) -> None:
        if state.torn_down:
            return
        task = asyncio.create_task(
            teardown_ssh_state(
                state,
                gate,
                publisher=publisher,
                behavior_tracker=tracker,
                on_done=_on_teardown_done,
            )
        )
        teardown_tasks.add(task)
        task.add_done_callback(teardown_tasks.discard)

    class EdgeSSHServer(asyncssh.SSHServer):
        def __init__(self) -> None:
            self._conn: asyncssh.SSHServerConnection | None = None
            self._offered_pubkeys: list[str] = []

        def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
            self._conn = conn

        def connection_lost(self, exc: Exception | None) -> None:
            if self._conn is None:
                return
            state = self._conn.get_extra_info("session_state")
            if isinstance(state, _SSHSessionState) and not state.torn_down:
                _schedule_teardown(state)

        def password_auth_supported(self) -> bool:
            return True

        def public_key_auth_supported(self) -> bool:
            return True

        def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
            fp = key.get_fingerprint("sha256")
            if fp and fp not in self._offered_pubkeys:
                self._offered_pubkeys.append(fp)
            # Capture offered key fingerprints for Tier 0 while Gate still governs auth.
            return False

        def kbdint_auth_supported(self) -> bool:
            return False

        async def validate_password(self, username: str, password: str) -> bool:
            if self._conn is None:
                return False
            peername = self._conn.get_extra_info("peername")
            source_ip = str(peername[0]) if peername else "unknown"

            tier0 = extract_ssh_tier0(self._conn, self._offered_pubkeys)
            timing = tracker.record_credential_attempt(
                source_ip, "ssh", username, password
            )
            timing_bucket = "rapid_spray" if timing.likely_bot else "interactive"

            decision = await asyncio.to_thread(
                check_gate,
                gate,
                username,
                password,
                "ssh",
                source_ip,
                None,
                tier0.offered_pubkey_fingerprints,
                tier0.hassh,
                None,
                None,
                timing_bucket,
            )
            allowed = bool(
                decision.allowed
                and decision.container is not None
                and decision.identity_id is not None
            )

            session_id: str | None = None
            if allowed and decision.container is not None and decision.identity_id:
                session_id = str(uuid4())
                now = time.monotonic()
                gate.register_session(
                    session_id,
                    source_ip,
                    decision.identity_id,
                    decision.container.container_id,
                )
                state = _SSHSessionState(
                    session_id=session_id,
                    source_ip=source_ip,
                    username=username,
                    decision=decision,
                    started_at=now,
                    last_activity=now,
                )
                active_states[session_id] = (state, self._conn)
                all_torn_down.clear()
                self._conn.set_extra_info(session_state=state)

            reason = (
                "no_container"
                if (decision.allowed and not allowed)
                else decision.reason
            )
            container_id = (
                decision.container.container_id
                if decision.container is not None
                else None
            )
            await safe_publish(
                publisher,
                Event(
                    session_id=session_id,
                    identity_id=decision.identity_id,
                    door=Door.SSH,
                    type=EventType.SSH_AUTH_ATTEMPT,
                    payload={
                        "src_ip": source_ip,
                        "username": username,
                        "password": password,
                        "allowed": allowed,
                        "reason": reason,
                        "credential_kind": decision.kind,
                        "container_id": container_id,
                        "hassh": tier0.hassh,
                        "client_version": tier0.client_version,
                        "offered_pubkey_fingerprints": tier0.offered_pubkey_fingerprints,
                        "likely_bot": timing.likely_bot,
                        "is_returner": decision.is_returner,
                    },
                ),
            )
            await safe_publish(
                publisher,
                Event(
                    session_id=session_id,
                    identity_id=decision.identity_id,
                    door=Door.SSH,
                    type=EventType.GATE_DECISION,
                    payload={
                        "decision": "allow" if allowed else "deny",
                        "reason": reason,
                        "username": username,
                        "credential_kind": decision.kind,
                        "src_ip": source_ip,
                    },
                ),
            )
            if decision.ip_blocked:
                await safe_publish(
                    publisher,
                    Event(
                        identity_id=decision.identity_id,
                        door=Door.SSH,
                        type=EventType.IP_BLOCKED,
                        payload={
                            "src_ip": source_ip,
                            "failures_in_window": decision.failures_in_window,
                            "block_duration_s": decision.block_duration_s,
                        },
                    ),
                )
            if not allowed and (
                decision.reason
                in {"ip_session_cap", "container_cap", "allocate_failed"}
                or (decision.allowed and decision.container is None)
            ):
                await safe_publish(
                    publisher,
                    Event(
                        identity_id=decision.identity_id,
                        door=Door.SSH,
                        type=EventType.CAPACITY_DENIED,
                        payload={
                            "src_ip": source_ip,
                            "username": username,
                            "reason": reason,
                            "error_code": decision.error_code or reason,
                        },
                    ),
                )
            if allowed and container_id is not None:
                await safe_publish(
                    publisher,
                    Event(
                        session_id=session_id,
                        identity_id=decision.identity_id,
                        door=Door.SSH,
                        type=EventType.SESSION_STARTED,
                        payload={
                            "src_ip": source_ip,
                            "username": username,
                            "credential_kind": decision.kind,
                            "container_id": container_id,
                            "hassh": tier0.hassh,
                            "is_returner": decision.is_returner,
                            "likely_bot": timing.likely_bot,
                        },
                    ),
                )
            return allowed

    async def handle_process(process: asyncssh.SSHServerProcess[bytes]) -> None:
        state = process.get_extra_info("session_state")
        if not isinstance(state, _SSHSessionState) or state.decision.container is None:
            process.exit(1)
            return

        container = state.decision.container
        client_conn = process.channel.get_connection()

        try:
            upstream_conn = await asyncssh.connect(
                container.ip,
                port=container.ssh_port,
                username=state.username,
                client_keys=[client_key],
                known_hosts=None,
                connect_timeout=config.upstream_connect_timeout_s,
            )
        except (asyncssh.Error, OSError, TimeoutError) as exc:
            logger.warning(
                "Upstream SSH connect failed for %s@%s:%s (%s): %s",
                state.username,
                container.ip,
                container.ssh_port,
                container.container_id,
                exc,
            )
            state.end_reason = "proxy_error"
            process.exit(1)
            with contextlib.suppress(Exception):
                client_conn.close()
            _schedule_teardown(state)
            return

        state.upstream_conn = upstream_conn
        cmd_buffer = ShellCommandBuffer()
        is_exec = process.command is not None

        if is_exec:
            cmd_timing = tracker.record_command_timing(state.session_id)
            await safe_publish(
                publisher,
                Event(
                    session_id=state.session_id,
                    identity_id=state.decision.identity_id,
                    door=Door.SSH,
                    type=EventType.SSH_COMMAND,
                    payload={
                        "command": process.command,
                        "mode": "exec",
                        "username": state.username,
                        "src_ip": state.source_ip,
                        "interval_ms": cmd_timing.last_interval_ms,
                    },
                ),
            )

        idle_s = float(
            config.idle_timeout_override_s
            if config.idle_timeout_override_s is not None
            else (state.decision.idle_timeout_s or 900)
        )
        hard_s = float(
            config.hard_cap_override_s
            if config.hard_cap_override_s is not None
            else (state.decision.hard_cap_s or 1800)
        )

        try:
            if is_exec:
                upstream_proc = await upstream_conn.create_process(
                    process.command,
                    encoding=None,
                )
            else:
                term_size = process.get_terminal_size()
                upstream_proc = await upstream_conn.create_process(
                    term_type=process.get_terminal_type(),
                    term_size=term_size if any(term_size) else None,
                    encoding=None,
                )

            async def _on_stdin(chunk: bytes) -> None:
                state.last_activity = time.monotonic()
                if not is_exec:
                    for cmd in cmd_buffer.feed(chunk):
                        cmd_timing = tracker.record_command_timing(state.session_id)
                        await safe_publish(
                            publisher,
                            Event(
                                session_id=state.session_id,
                                identity_id=state.decision.identity_id,
                                door=Door.SSH,
                                type=EventType.SSH_COMMAND,
                                payload={
                                    "command": cmd,
                                    "mode": "shell",
                                    "username": state.username,
                                    "src_ip": state.source_ip,
                                    "interval_ms": cmd_timing.last_interval_ms,
                                },
                            ),
                        )

            async def _on_output(_: bytes) -> None:
                state.last_activity = time.monotonic()

            stdin_task = asyncio.create_task(
                _pipe_stream(
                    process.stdin,
                    upstream_proc.stdin,
                    on_chunk=_on_stdin,
                    send_eof_on_done=True,
                )
            )
            stdout_task = asyncio.create_task(
                _pipe_stream(upstream_proc.stdout, process.stdout, _on_output)
            )
            stderr_task = asyncio.create_task(
                _pipe_stream(upstream_proc.stderr, process.stderr, _on_output)
            )
            watchdog_task = asyncio.create_task(
                _watch_timeouts(state, idle_s, hard_s, client_conn, upstream_conn)
            )

            async def _drain_outputs() -> None:
                await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)

            drain_task = asyncio.create_task(_drain_outputs())
            done, _ = await asyncio.wait(
                {drain_task, watchdog_task},
                return_when=asyncio.FIRST_COMPLETED,
            )

            if watchdog_task in done:
                for task in (stdin_task, stdout_task, stderr_task, drain_task):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(
                    stdin_task,
                    stdout_task,
                    stderr_task,
                    drain_task,
                    return_exceptions=True,
                )
                with contextlib.suppress(Exception):
                    process.exit(143)
                return

            if not watchdog_task.done():
                watchdog_task.cancel()
            if not stdin_task.done():
                stdin_task.cancel()
            await asyncio.gather(
                stdin_task, drain_task, watchdog_task, return_exceptions=True
            )

            completed = await upstream_proc.wait(check=False)
            code = completed.exit_status if completed.exit_status is not None else 0
            process.exit(code)
        except (asyncssh.Error, OSError) as exc:
            logger.warning("SSH relay error for session %s: %s", state.session_id, exc)
            state.end_reason = "proxy_error"
            with contextlib.suppress(Exception):
                process.exit(1)
        finally:
            with contextlib.suppress(Exception):
                upstream_conn.close()

    server = await asyncssh.create_server(
        EdgeSSHServer,
        config.host,
        config.port,
        server_host_keys=[host_key],
        server_version=config.server_version,
        process_factory=handle_process,
        encoding=None,
        line_editor=False,
        allow_pty=True,
        x11_forwarding=False,
        agent_forwarding=False,
        allow_scp=False,
    )
    handle = SSHProxyHandle(
        server=server,
        host_key=host_key,
        teardown_tasks=teardown_tasks,
        active_states=active_states,
        all_torn_down=all_torn_down,
        schedule_teardown=_schedule_teardown,
    )
    monitor = BrainHealthMonitor(
        config=BrainHealthConfig(
            health_url=config.brain_health_url,
            check_interval_s=config.brain_check_interval_s,
            failure_threshold=config.brain_failure_threshold,
        ),
        on_failure=lambda: handle.terminate_all_sessions(reason="brain_error"),
        probe=brain_probe,
    )
    if monitor.enabled:
        handle.attach_brain_monitor(monitor)
        monitor.start()
    return handle


async def _serve_forever(
    gate: Gate,
    config: SSHProxyConfig,
    publisher: AsyncEventPublisher | None,
) -> None:
    handle = await start_ssh_proxy(gate=gate, config=config, publisher=publisher)
    logger.info("Edge SSH proxy listening on %s:%s", config.host, handle.port)
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop_event.set)
    try:
        await stop_event.wait()
    finally:
        await handle.close()
        if publisher is not None and hasattr(publisher, "close"):
            await publisher.close()


def main() -> None:
    """CLI entrypoint to run the Edge AsyncSSH proxy."""
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    gate = build_default_gate(
        registry_url=os.getenv("REGISTRY_URL", "http://127.0.0.1:8001"),
        controller_url=os.getenv("CONTROLLER_URL", "http://127.0.0.1:8000"),
    )
    config = SSHProxyConfig(
        host=os.getenv("SSH_PROXY_HOST", "0.0.0.0"),
        port=int(os.getenv("SSH_PROXY_PORT", "2222")),
        server_host_key=Path(
            os.getenv("SSH_HOST_KEY_PATH", str(DEFAULT_HOST_KEY_PATH))
        ),
        proxy_client_key=Path(
            os.getenv("PROXY_CLIENT_KEY_PATH", str(DEFAULT_CLIENT_KEY_PATH))
        ),
        server_version=os.getenv("SSH_SERVER_BANNER", DEFAULT_SERVER_BANNER),
        brain_health_url=os.getenv("BRAIN_HEALTH_URL"),
    )
    publisher = build_async_publisher_from_env()
    asyncio.run(_serve_forever(gate=gate, config=config, publisher=publisher))


if __name__ == "__main__":
    main()
