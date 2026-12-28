"""Tests for the Edge AsyncSSH terminate-and-reoriginate proxy."""

import asyncio
import stat
from pathlib import Path

import asyncssh
import pytest

from common.events import EventType
from edge.events import AsyncInMemoryEventPublisher
from edge.gate import AllocationResult, DestroyResult, Gate
from edge.ssh_proxy import (
    DEFAULT_SERVER_BANNER,
    SSHProxyConfig,
    load_or_create_host_key,
    start_ssh_proxy,
)
from registry.models import IssueCredentialRequest
from registry.policy import load_gate_policy
from registry.store import RegistryStore


class SpyController:
    """In-memory controller double recording allocate and destroy calls."""

    def __init__(self, backend_port: int) -> None:
        self.backend_port = backend_port
        self.allocate_calls: list[str] = []
        self.destroy_calls: list[str] = []

    def allocate(self, identity_id: str) -> AllocationResult:
        self.allocate_calls.append(identity_id)
        idx = len(self.allocate_calls)
        return AllocationResult(
            container_id=f"decoy-ssh-{idx:04d}",
            ip="127.0.0.1",
            ssh_port=self.backend_port,
            reused=False,
        )

    def destroy(self, container_id: str) -> DestroyResult:
        self.destroy_calls.append(container_id)
        return DestroyResult(destroyed=True, diff_saved=True)


async def _start_mock_backend(
    authorized_pub_key: asyncssh.SSHKey,
) -> tuple[asyncssh.SSHAcceptor, int]:
    """Start an in-process mock decoy container sshd accepting only proxy key."""
    backend_host_key = asyncssh.generate_private_key("ssh-ed25519")

    class MockBackendServer(asyncssh.SSHServer):
        def public_key_auth_supported(self) -> bool:
            return True

        def password_auth_supported(self) -> bool:
            return False

        def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
            return key == authorized_pub_key

    async def handle_backend(process: asyncssh.SSHServerProcess[bytes]) -> None:
        user = str(process.get_extra_info("username") or "unknown")
        if process.command is not None:
            cmd = process.command
            if cmd == "whoami":
                process.stdout.write(f"{user}\n".encode())
                process.exit(0)
            elif cmd == "fail-cmd":
                process.stderr.write(b"boom\n")
                process.exit(2)
            else:
                process.stdout.write(f"exec:{user}:{cmd}\n".encode())
                process.exit(0)
            return

        # Minimal interactive shell loop supporting backspace and `exit`.
        process.stdout.write(b"$ ")
        await process.stdout.drain()
        buf: list[str] = []
        while True:
            chunk = await process.stdin.read(1024)
            if not chunk:
                process.exit(0)
                return
            for ch in chunk.decode("utf-8", errors="replace"):
                if ch in ("\r", "\n"):
                    line = "".join(buf).strip()
                    buf.clear()
                    if not line:
                        process.stdout.write(b"$ ")
                    elif line == "whoami":
                        process.stdout.write(f"{user}\n$ ".encode())
                    elif line == "id":
                        process.stdout.write(f"uid=1000({user})\n$ ".encode())
                    elif line == "exit":
                        process.stdout.write(b"logout\n")
                        await process.stdout.drain()
                        process.exit(0)
                        return
                    else:
                        process.stdout.write(f"unknown:{line}\n$ ".encode())
                    await process.stdout.drain()
                elif ch in ("\x7f", "\x08"):
                    if buf:
                        buf.pop()
                else:
                    buf.append(ch)

    srv = await asyncssh.create_server(
        MockBackendServer,
        "127.0.0.1",
        0,
        server_host_keys=[backend_host_key],
        process_factory=handle_backend,
        encoding=None,
        line_editor=False,
        allow_pty=True,
    )
    port = int(srv.sockets[0].getsockname()[1])
    return srv, port


def test_host_key_persists_and_banner_matches_config(tmp_path: Path) -> None:
    key_path = tmp_path / "keys" / "ssh_host_ed25519_key"
    first = load_or_create_host_key(key_path)
    second = load_or_create_host_key(key_path)
    assert first == second
    assert first.export_public_key() == second.export_public_key()
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600

    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    proxy_client_key = asyncssh.generate_private_key("ssh-ed25519")
    proxy_pub_key = asyncssh.import_public_key(proxy_client_key.export_public_key())

    async def scenario() -> None:
        backend, backend_port = await _start_mock_backend(proxy_pub_key)
        controller = SpyController(backend_port)
        gate = Gate(
            policy=policy,
            auth_check=store.check_auth,
            allocator=controller.allocate,
            destroyer=controller.destroy,
            expire_identity=store.expire_identity,
        )
        handle = await start_ssh_proxy(
            gate=gate,
            config=SSHProxyConfig(
                host="127.0.0.1",
                port=0,
                server_host_key=key_path,
                proxy_client_key=proxy_client_key,
            ),
        )
        try:
            async with asyncssh.connect(
                "127.0.0.1",
                port=handle.port,
                username="admin",
                password="admin123",
                known_hosts=None,
            ) as conn:
                version = conn.get_extra_info("server_version")
                assert version == f"SSH-2.0-{DEFAULT_SERVER_BANNER}"
                assert (
                    conn.get_server_host_key().export_public_key()
                    == first.export_public_key()
                )
        finally:
            await handle.close()
            backend.close()
            await backend.wait_closed()

    try:
        asyncio.run(scenario())
    finally:
        store.close()


def test_root_and_bad_password_denied_without_allocation(tmp_path: Path) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()
    proxy_client_key = asyncssh.generate_private_key("ssh-ed25519")
    proxy_pub_key = asyncssh.import_public_key(proxy_client_key.export_public_key())

    async def scenario() -> None:
        backend, backend_port = await _start_mock_backend(proxy_pub_key)
        controller = SpyController(backend_port)
        gate = Gate(
            policy=policy,
            auth_check=store.check_auth,
            allocator=controller.allocate,
            destroyer=controller.destroy,
            expire_identity=store.expire_identity,
        )
        handle = await start_ssh_proxy(
            gate=gate,
            config=SSHProxyConfig(
                host="127.0.0.1",
                port=0,
                server_host_key=tmp_path / "host_key",
                proxy_client_key=proxy_client_key,
            ),
            publisher=publisher,
        )
        try:
            with pytest.raises(asyncssh.PermissionDenied):
                await asyncssh.connect(
                    "127.0.0.1",
                    port=handle.port,
                    username="root",
                    password="root",
                    known_hosts=None,
                )
            with pytest.raises(asyncssh.PermissionDenied):
                await asyncssh.connect(
                    "127.0.0.1",
                    port=handle.port,
                    username="admin",
                    password="wrong-password",
                    known_hosts=None,
                )
            assert controller.allocate_calls == []
            assert controller.destroy_calls == []
        finally:
            await handle.close()
            backend.close()
            await backend.wait_closed()

    try:
        asyncio.run(scenario())
        assert [e.type for e in publisher.events] == [
            EventType.SSH_AUTH_ATTEMPT,
            EventType.GATE_DECISION,
            EventType.SSH_AUTH_ATTEMPT,
            EventType.GATE_DECISION,
        ]
        assert publisher.events[0].payload["allowed"] is False
        assert publisher.events[0].payload["reason"] == "denied_user"
        assert publisher.events[1].payload["decision"] == "deny"
        assert publisher.events[1].payload["reason"] == "denied_user"
        assert publisher.events[2].payload["allowed"] is False
        assert publisher.events[2].payload["reason"] == "invalid_credentials"
        assert publisher.events[3].payload["decision"] == "deny"
        assert publisher.events[3].payload["reason"] == "invalid_credentials"
    finally:
        store.close()


def test_bait_pair_exec_reoriginates_and_tears_down_on_disconnect(
    tmp_path: Path,
) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()
    proxy_client_key = asyncssh.generate_private_key("ssh-ed25519")
    proxy_pub_key = asyncssh.import_public_key(proxy_client_key.export_public_key())

    async def scenario() -> None:
        backend, backend_port = await _start_mock_backend(proxy_pub_key)
        controller = SpyController(backend_port)
        gate = Gate(
            policy=policy,
            auth_check=store.check_auth,
            allocator=controller.allocate,
            destroyer=controller.destroy,
            expire_identity=store.expire_identity,
        )
        handle = await start_ssh_proxy(
            gate=gate,
            config=SSHProxyConfig(
                host="127.0.0.1",
                port=0,
                server_host_key=tmp_path / "host_key",
                proxy_client_key=proxy_client_key,
            ),
            publisher=publisher,
        )
        try:
            async with asyncssh.connect(
                "127.0.0.1",
                port=handle.port,
                username="admin",
                password="admin123",
                known_hosts=None,
            ) as conn:
                res = await conn.run("whoami", check=True)
                assert res.stdout.strip() == "admin"

                fail_res = await conn.run("fail-cmd", check=False)
                assert fail_res.exit_status == 2
                assert "boom" in fail_res.stderr

            await handle.wait_teardowns()
            assert controller.allocate_calls != []
            assert controller.destroy_calls == ["decoy-ssh-0001"]
        finally:
            await handle.close()
            backend.close()
            await backend.wait_closed()

    try:
        asyncio.run(scenario())
        assert [e.type for e in publisher.events] == [
            EventType.SSH_AUTH_ATTEMPT,
            EventType.GATE_DECISION,
            EventType.SESSION_STARTED,
            EventType.SSH_COMMAND,
            EventType.SSH_COMMAND,
            EventType.SESSION_ENDED,
        ]
        auth_evt = publisher.events[0]
        assert auth_evt.payload["allowed"] is True
        assert auth_evt.session_id is not None
        assert auth_evt.identity_id is not None
        assert publisher.events[1].payload == {
            "decision": "allow",
            "reason": "matched_bait_fixed",
            "username": "admin",
            "credential_kind": "bait_fixed",
            "src_ip": "127.0.0.1",
        }
        session_started_payload = publisher.events[2].payload
        assert session_started_payload["src_ip"] == "127.0.0.1"
        assert session_started_payload["username"] == "admin"
        assert session_started_payload["credential_kind"] == "bait_fixed"
        assert session_started_payload["container_id"] == "decoy-ssh-0001"
        assert len(session_started_payload["hassh"]) == 32
        assert session_started_payload["is_returner"] is False
        assert session_started_payload["likely_bot"] is False
        assert publisher.events[3].session_id == auth_evt.session_id
        assert publisher.events[3].identity_id == auth_evt.identity_id
        assert publisher.events[3].payload["command"] == "whoami"
        assert publisher.events[4].payload["command"] == "fail-cmd"
        assert publisher.events[5].session_id == auth_evt.session_id
        assert publisher.events[5].payload["reason"] == "client_disconnect"
        assert publisher.events[5].payload["duration_s"] >= 0.0
    finally:
        store.close()


def test_interactive_shell_relays_io_and_captures_commands(tmp_path: Path) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()
    proxy_client_key = asyncssh.generate_private_key("ssh-ed25519")
    proxy_pub_key = asyncssh.import_public_key(proxy_client_key.export_public_key())

    async def scenario() -> None:
        backend, backend_port = await _start_mock_backend(proxy_pub_key)
        controller = SpyController(backend_port)
        gate = Gate(
            policy=policy,
            auth_check=store.check_auth,
            allocator=controller.allocate,
            destroyer=controller.destroy,
            expire_identity=store.expire_identity,
        )
        handle = await start_ssh_proxy(
            gate=gate,
            config=SSHProxyConfig(
                host="127.0.0.1",
                port=0,
                server_host_key=tmp_path / "host_key",
                proxy_client_key=proxy_client_key,
            ),
            publisher=publisher,
        )
        try:
            async with asyncssh.connect(
                "127.0.0.1",
                port=handle.port,
                username="deploy",
                password="deploy2024",
                known_hosts=None,
            ) as conn:
                proc = await conn.create_process(term_type="xterm-256color")
                prompt = await asyncio.wait_for(proc.stdout.read(64), timeout=2.0)
                assert "$" in prompt

                proc.stdin.write("whoami\n")
                out1 = await asyncio.wait_for(proc.stdout.read(64), timeout=2.0)
                assert "deploy" in out1

                # Test backspace editing before Enter
                proc.stdin.write("ix\x7fd\n")
                out2 = await asyncio.wait_for(proc.stdout.read(64), timeout=2.0)
                assert "uid=1000(deploy)" in out2

                proc.stdin.write("exit\n")
                completed = await asyncio.wait_for(proc.wait(check=False), timeout=2.0)
                assert completed.exit_status == 0
                assert "logout" in completed.stdout

            await handle.wait_teardowns()
            assert controller.destroy_calls == ["decoy-ssh-0001"]
        finally:
            await handle.close()
            backend.close()
            await backend.wait_closed()

    try:
        asyncio.run(scenario())
        cmds = [
            e.payload["command"]
            for e in publisher.events
            if e.type == EventType.SSH_COMMAND
        ]
        assert cmds == ["whoami", "id", "exit"]
    finally:
        store.close()


def test_idle_timeout_closes_session_and_tears_down(tmp_path: Path) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()
    proxy_client_key = asyncssh.generate_private_key("ssh-ed25519")
    proxy_pub_key = asyncssh.import_public_key(proxy_client_key.export_public_key())

    async def scenario() -> None:
        backend, backend_port = await _start_mock_backend(proxy_pub_key)
        controller = SpyController(backend_port)
        gate = Gate(
            policy=policy,
            auth_check=store.check_auth,
            allocator=controller.allocate,
            destroyer=controller.destroy,
            expire_identity=store.expire_identity,
        )
        handle = await start_ssh_proxy(
            gate=gate,
            config=SSHProxyConfig(
                host="127.0.0.1",
                port=0,
                server_host_key=tmp_path / "host_key",
                proxy_client_key=proxy_client_key,
                idle_timeout_override_s=0.15,
            ),
            publisher=publisher,
        )
        try:
            async with asyncssh.connect(
                "127.0.0.1",
                port=handle.port,
                username="backup",
                password="backup",
                known_hosts=None,
            ) as conn:
                proc = await conn.create_process(term_type="xterm")
                await asyncio.wait_for(proc.stdout.read(64), timeout=2.0)
                await asyncio.wait_for(conn.wait_closed(), timeout=2.0)

            await handle.wait_teardowns()
            assert controller.destroy_calls == ["decoy-ssh-0001"]
        finally:
            await handle.close()
            backend.close()
            await backend.wait_closed()

    try:
        asyncio.run(scenario())
        started = [e for e in publisher.events if e.type == EventType.SESSION_STARTED]
        ended = [e for e in publisher.events if e.type == EventType.SESSION_ENDED]
        assert len(started) == 1
        assert len(ended) == 1
        assert ended[0].payload["reason"] == "idle_timeout"
        assert ended[0].payload["duration_s"] >= 0.0
    finally:
        store.close()


def test_generated_credential_works_and_expires_after_disconnect(
    tmp_path: Path,
) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    issued = store.issue_credential(
        IssueCredentialRequest(visitor_key="cookie-ssh", source_ip="127.0.0.1")
    )
    proxy_client_key = asyncssh.generate_private_key("ssh-ed25519")
    proxy_pub_key = asyncssh.import_public_key(proxy_client_key.export_public_key())

    async def scenario() -> None:
        backend, backend_port = await _start_mock_backend(proxy_pub_key)
        controller = SpyController(backend_port)
        gate = Gate(
            policy=policy,
            auth_check=store.check_auth,
            allocator=controller.allocate,
            destroyer=controller.destroy,
            expire_identity=store.expire_identity,
        )
        handle = await start_ssh_proxy(
            gate=gate,
            config=SSHProxyConfig(
                host="127.0.0.1",
                port=0,
                server_host_key=tmp_path / "host_key",
                proxy_client_key=proxy_client_key,
            ),
        )
        try:
            async with asyncssh.connect(
                "127.0.0.1",
                port=handle.port,
                username=issued.username,
                password=issued.password,
                known_hosts=None,
            ) as conn:
                res = await conn.run("whoami", check=True)
                assert res.stdout.strip() == "deploy"

            await handle.wait_teardowns()
            assert controller.destroy_calls == ["decoy-ssh-0001"]

            # Credential is now expired after teardown and cannot be reused.
            with pytest.raises(asyncssh.PermissionDenied):
                await asyncssh.connect(
                    "127.0.0.1",
                    port=handle.port,
                    username=issued.username,
                    password=issued.password,
                    known_hosts=None,
                )
        finally:
            await handle.close()
            backend.close()
            await backend.wait_closed()

    try:
        asyncio.run(scenario())
    finally:
        store.close()


def test_capacity_denied_and_ip_blocked_events(tmp_path: Path) -> None:
    policy = load_gate_policy().model_copy(deep=True)
    policy.rate_limit.exempt_ips = []
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()
    proxy_client_key = asyncssh.generate_private_key("ssh-ed25519")

    def failing_allocate(_: str) -> AllocationResult:
        raise RuntimeError("controller down")

    gate = Gate(
        policy=policy,
        auth_check=store.check_auth,
        allocator=failing_allocate,
    )

    async def scenario() -> None:
        handle = await start_ssh_proxy(
            gate=gate,
            config=SSHProxyConfig(
                host="127.0.0.1",
                port=0,
                server_host_key=tmp_path / "host_key",
                proxy_client_key=proxy_client_key,
            ),
            publisher=publisher,
        )
        try:
            # 1. Valid credentials with allocator failure -> CAPACITY_DENIED
            with pytest.raises(asyncssh.PermissionDenied):
                await asyncssh.connect(
                    "127.0.0.1",
                    port=handle.port,
                    username="admin",
                    password="admin123",
                    known_hosts=None,
                    preferred_auth=["password"],
                )

            # 2. Exceed 20 failures in 60s -> IP_BLOCKED on the 21st attempt
            for _ in range(21):
                with pytest.raises(asyncssh.PermissionDenied):
                    await asyncssh.connect(
                        "127.0.0.1",
                        port=handle.port,
                        username="admin",
                        password="wrong",
                        known_hosts=None,
                        preferred_auth=["password"],
                    )
        finally:
            await handle.close()

    try:
        asyncio.run(scenario())
        cap_events = [
            e for e in publisher.events if e.type == EventType.CAPACITY_DENIED
        ]
        assert len(cap_events) == 1
        assert cap_events[0].payload == {
            "src_ip": "127.0.0.1",
            "username": "admin",
            "reason": "allocate_failed",
            "error_code": "allocate_failed",
        }
        blocked_events = [e for e in publisher.events if e.type == EventType.IP_BLOCKED]
        assert len(blocked_events) == 1
        assert blocked_events[0].payload == {
            "src_ip": "127.0.0.1",
            "failures_in_window": 21,
            "block_duration_s": policy.rate_limit.block_duration_s,
        }
    finally:
        store.close()


def test_ssh_proxy_captures_hassh_and_offered_pubkey_merges_returner(
    tmp_path: Path,
) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()
    proxy_client_key = asyncssh.generate_private_key("ssh-ed25519")
    proxy_pub_key = asyncssh.import_public_key(proxy_client_key.export_public_key())
    attacker_key = asyncssh.generate_private_key("ssh-ed25519")
    expected_fp = attacker_key.get_fingerprint("sha256")

    async def scenario() -> None:
        backend, backend_port = await _start_mock_backend(proxy_pub_key)
        controller = SpyController(backend_port)
        gate = Gate(
            policy=policy,
            auth_check=store.check_auth,
            allocator=controller.allocate,
            destroyer=controller.destroy,
            expire_identity=store.expire_identity,
        )
        handle = await start_ssh_proxy(
            gate=gate,
            config=SSHProxyConfig(
                host="127.0.0.1",
                port=0,
                server_host_key=tmp_path / "host_key",
                proxy_client_key=proxy_client_key,
            ),
            publisher=publisher,
        )
        try:
            # 1st login offers attacker_key (rejected for pubkey auth, allowed via password)
            async with asyncssh.connect(
                "127.0.0.1",
                port=handle.port,
                username="admin",
                password="admin123",
                client_keys=[attacker_key],
                known_hosts=None,
            ) as conn1:
                res = await conn1.run("whoami", check=True)
                assert res.stdout.strip() == "admin"
            await handle.wait_teardowns()

            # 2nd login offers same attacker_key -> merges into same identity & flags returner
            async with asyncssh.connect(
                "127.0.0.1",
                port=handle.port,
                username="deploy",
                password="deploy2024",
                client_keys=[attacker_key],
                known_hosts=None,
            ) as conn2:
                res2 = await conn2.run("whoami", check=True)
                assert res2.stdout.strip() == "deploy"
            await handle.wait_teardowns()
        finally:
            await handle.close()
            backend.close()
            await backend.wait_closed()

    try:
        asyncio.run(scenario())
        auth_events = [
            e for e in publisher.events if e.type == EventType.SSH_AUTH_ATTEMPT
        ]
        assert len(auth_events) == 2
        assert all("password" not in e.payload for e in auth_events)
        assert auth_events[0].identity_id is not None
        assert auth_events[1].identity_id == auth_events[0].identity_id
        assert len(auth_events[0].payload["hassh"]) == 32
        assert "AsyncSSH" in (auth_events[0].payload["client_version"] or "")
        assert expected_fp in auth_events[0].payload["offered_pubkey_fingerprints"]
        assert auth_events[0].payload["is_returner"] is False
        assert auth_events[1].payload["is_returner"] is True
    finally:
        store.close()
