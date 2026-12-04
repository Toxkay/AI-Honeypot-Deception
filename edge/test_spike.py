"""Phase 0 spike verification tests for AsyncSSH re-origination and aiohttp POST capture."""

import asyncio
from pathlib import Path

import asyncssh
from aiohttp import ClientSession, web

from common.events import Door, Event, EventType
from edge.events import AsyncInMemoryEventPublisher
from edge.gate import AllocationResult, Gate, check_gate
from registry.policy import load_gate_policy
from registry.store import RegistryStore


def test_asyncssh_terminate_and_reoriginate_with_key(tmp_path: Path) -> None:
    """Prove AsyncSSH can check Gate on password auth and re-originate via key."""
    edge_host_key = asyncssh.generate_private_key("ssh-ed25519")
    backend_host_key = asyncssh.generate_private_key("ssh-ed25519")
    proxy_client_key = asyncssh.generate_private_key("ssh-ed25519")
    proxy_pub_key = asyncssh.import_public_key(proxy_client_key.export_public_key())

    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()

    async def scenario() -> None:
        # 1. Mock decoy container sshd: accepts ONLY proxy's Ed25519 key (no passwords).
        class BackendServer(asyncssh.SSHServer):
            def public_key_auth_supported(self) -> bool:
                return True

            def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
                return username == "admin" and key == proxy_pub_key

        async def handle_backend(process: asyncssh.SSHServerProcess[str]) -> None:
            cmd = process.command or ""
            process.stdout.write(f"decoy:{process.get_extra_info('username')}:{cmd}\n")
            process.exit(0)

        backend_srv = await asyncssh.create_server(
            BackendServer,
            "127.0.0.1",
            0,
            server_host_keys=[backend_host_key],
            process_factory=handle_backend,
        )
        backend_port = backend_srv.sockets[0].getsockname()[1]

        def allocate(_: str) -> AllocationResult:
            return AllocationResult(
                container_id="decoy-00000001",
                ip="127.0.0.1",
                ssh_port=backend_port,
                reused=False,
            )

        gate = Gate(policy=policy, auth_check=store.check_auth, allocator=allocate)

        # 2. Edge SSH proxy: checks Gate on password auth, opens 2nd hop with Ed25519 key.
        class ProxyServer(asyncssh.SSHServer):
            def password_auth_supported(self) -> bool:
                return True

            async def validate_password(self, username: str, password: str) -> bool:
                peer = self._conn.get_extra_info("peername")[0]
                decision = check_gate(gate, username, password, "ssh", peer)
                await publisher.publish(
                    Event(
                        identity_id=decision.identity_id,
                        door=Door.SSH,
                        type=EventType.SSH_AUTH_ATTEMPT,
                        payload={
                            "username": username,
                            "allowed": decision.allowed,
                            "reason": decision.reason,
                        },
                    )
                )
                if not decision.allowed:
                    return False
                self._conn.set_extra_info(gate_decision=decision)
                return True

            def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
                self._conn = conn

        async def handle_proxy(process: asyncssh.SSHServerProcess[str]) -> None:
            cmd = process.command or ""
            decision = process.get_extra_info("gate_decision")
            username = process.get_extra_info("username")
            container = decision.container
            await publisher.publish(
                Event(
                    identity_id=decision.identity_id,
                    door=Door.SSH,
                    type=EventType.SSH_COMMAND,
                    payload={"command": cmd},
                )
            )
            async with asyncssh.connect(
                container.ip,
                port=container.ssh_port,
                username=username,
                client_keys=[proxy_client_key],
                known_hosts=None,
            ) as upstream:
                result = await upstream.run(cmd, check=False)
                process.stdout.write(result.stdout or "")
                process.exit(result.exit_status or 0)

        proxy_srv = await asyncssh.create_server(
            ProxyServer,
            "127.0.0.1",
            0,
            server_host_keys=[edge_host_key],
            process_factory=handle_proxy,
        )
        proxy_port = proxy_srv.sockets[0].getsockname()[1]

        try:
            async with asyncssh.connect(
                "127.0.0.1",
                port=proxy_port,
                username="admin",
                password="admin123",
                known_hosts=None,
            ) as client:
                out = await client.run("whoami", check=True)
                assert out.stdout.strip() == "decoy:admin:whoami"
        finally:
            proxy_srv.close()
            backend_srv.close()
            await proxy_srv.wait_closed()
            await backend_srv.wait_closed()

    try:
        asyncio.run(scenario())
        assert [e.type for e in publisher.events] == [
            EventType.SSH_AUTH_ATTEMPT,
            EventType.SSH_COMMAND,
        ]
        assert publisher.events[1].payload["command"] == "whoami"
    finally:
        store.close()


def test_aiohttp_captures_post_body_and_forwards() -> None:
    """Prove aiohttp captures raw POST bodies and forwards them intact upstream."""
    publisher = AsyncInMemoryEventPublisher()

    async def scenario() -> None:
        upstream_received: list[bytes] = []

        async def upstream_login(request: web.Request) -> web.Response:
            body = await request.read()
            upstream_received.append(body)
            return web.Response(text=f"upstream-ok:{body.decode()}")

        upstream_app = web.Application()
        upstream_app.router.add_post("/login", upstream_login)
        upstream_runner = web.AppRunner(upstream_app)
        await upstream_runner.setup()
        upstream_site = web.TCPSite(upstream_runner, "127.0.0.1", 0)
        await upstream_site.start()
        upstream_port = upstream_site._server.sockets[0].getsockname()[1]

        async def proxy_login(request: web.Request) -> web.Response:
            raw_body = await request.read()
            await publisher.publish(
                Event(
                    door=Door.WEB,
                    type=EventType.WEB_POST_BODY,
                    payload={
                        "path": request.path,
                        "body": raw_body.decode("utf-8", errors="replace"),
                    },
                )
            )
            async with (
                ClientSession() as session,
                session.post(
                    f"http://127.0.0.1:{upstream_port}{request.path}",
                    data=raw_body,
                    headers={"Content-Type": request.content_type},
                ) as resp,
            ):
                text = await resp.text()
                return web.Response(status=resp.status, text=text)

        proxy_app = web.Application()
        proxy_app.router.add_post("/login", proxy_login)
        proxy_runner = web.AppRunner(proxy_app)
        await proxy_runner.setup()
        proxy_site = web.TCPSite(proxy_runner, "127.0.0.1", 0)
        await proxy_site.start()
        proxy_port = proxy_site._server.sockets[0].getsockname()[1]

        try:
            async with (
                ClientSession() as client,
                client.post(
                    f"http://127.0.0.1:{proxy_port}/login",
                    data={"username": "admin", "password": "admin123"},
                ) as resp,
            ):
                assert resp.status == 200
                text = await resp.text()
                assert text == "upstream-ok:username=admin&password=admin123"
        finally:
            await proxy_runner.cleanup()
            await upstream_runner.cleanup()

        assert upstream_received == [b"username=admin&password=admin123"]
        assert len(publisher.events) == 1
        assert publisher.events[0].type == EventType.WEB_POST_BODY
        assert publisher.events[0].payload["body"] == "username=admin&password=admin123"

    asyncio.run(scenario())
