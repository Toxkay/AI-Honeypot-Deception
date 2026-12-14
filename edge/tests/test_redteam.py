"""Front-door red-team, concurrency, and failure-mode tests for Phase 3."""

import asyncio
from pathlib import Path

import asyncssh
import pytest
from aiohttp import ClientSession, CookieJar, web

from common.events import EventType
from edge.events import AsyncInMemoryEventPublisher
from edge.gate import AllocationResult, DestroyResult, Gate
from edge.ssh_proxy import SSHProxyConfig, start_ssh_proxy
from edge.web_proxy import (
    DEFAULT_SERVER_HEADER,
    VISITOR_COOKIE_NAME,
    WebProxyConfig,
    build_web_app,
)
from registry.policy import load_gate_policy
from registry.store import RegistryStore


class SpyController:
    """In-memory controller double tracking concurrent allocations and destroys."""

    def __init__(self, http_port: int = 80, ssh_port: int = 22) -> None:
        self.http_port = http_port
        self.ssh_port = ssh_port
        self.allocate_calls: list[str] = []
        self.destroy_calls: list[str] = []

    def allocate(self, identity_id: str) -> AllocationResult:
        self.allocate_calls.append(identity_id)
        idx = len(self.allocate_calls)
        return AllocationResult(
            container_id=f"decoy-rt-{idx:04d}",
            ip="127.0.0.1",
            ssh_port=self.ssh_port,
            reused=False,
        )

    def destroy(self, container_id: str) -> DestroyResult:
        self.destroy_calls.append(container_id)
        return DestroyResult(destroyed=True, diff_saved=True)


async def _start_mock_ssh_backend(
    authorized_pub_key: asyncssh.SSHKey,
) -> tuple[asyncssh.SSHAcceptor, int]:
    host_key = asyncssh.generate_private_key("ssh-ed25519")

    class BackendServer(asyncssh.SSHServer):
        def public_key_auth_supported(self) -> bool:
            return True

        def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
            return key == authorized_pub_key

    async def handle_backend(process: asyncssh.SSHServerProcess[bytes]) -> None:
        user = str(process.get_extra_info("username") or "unknown")
        if process.command is not None:
            process.stdout.write(f"{user}:{process.command}\n".encode())
            process.exit(0)
            return
        process.stdout.write(b"$ ")
        await process.stdout.drain()
        while True:
            chunk = await process.stdin.read(1024)
            if not chunk:
                process.exit(0)
                return

    srv = await asyncssh.create_server(
        BackendServer,
        "127.0.0.1",
        0,
        server_host_keys=[host_key],
        process_factory=handle_backend,
        encoding=None,
        line_editor=False,
        allow_pty=True,
    )
    return srv, int(srv.sockets[0].getsockname()[1])


async def _start_mock_web_backend() -> tuple[web.AppRunner, int]:
    async def login_post(_: web.Request) -> web.Response:
        return web.HTTPFound("/customers")

    async def customers_get(_: web.Request) -> web.Response:
        return web.Response(text="ok-customers")

    app = web.Application()
    app.router.add_post("/login", login_post)
    app.router.add_get("/customers", customers_get)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    return runner, int(site._server.sockets[0].getsockname()[1])


async def _start_edge_web(
    gate: Gate,
    store: RegistryStore,
    config: WebProxyConfig,
    publisher: AsyncInMemoryEventPublisher,
    brain_probe=None,
) -> tuple[web.AppRunner, int]:
    app = build_web_app(
        gate=gate,
        issue_credential=store.issue_credential,
        config=config,
        publisher=publisher,
        record_signals=store.record_signals,
        brain_probe=brain_probe,
    )
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    return runner, int(site._server.sockets[0].getsockname()[1])


def test_redteam_root_never_accepted_on_ssh_or_web(tmp_path: Path) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()
    proxy_key = asyncssh.generate_private_key("ssh-ed25519")
    controller = SpyController()
    gate = Gate(
        policy=policy,
        auth_check=store.check_auth,
        allocator=controller.allocate,
        destroyer=controller.destroy,
        expire_identity=store.expire_identity,
    )

    async def scenario() -> None:
        web_runner, web_port = await _start_edge_web(
            gate, store, WebProxyConfig(), publisher
        )
        ssh_handle = await start_ssh_proxy(
            gate=gate,
            config=SSHProxyConfig(
                host="127.0.0.1",
                port=0,
                server_host_key=tmp_path / "host_key",
                proxy_client_key=proxy_key,
            ),
            publisher=publisher,
        )
        try:
            for pw in ("root", "toor", "admin123", ""):
                with pytest.raises(asyncssh.PermissionDenied):
                    await asyncssh.connect(
                        "127.0.0.1",
                        port=ssh_handle.port,
                        username="root",
                        password=pw,
                        known_hosts=None,
                        preferred_auth=["password"],
                    )
            async with ClientSession() as client:
                for pw in ("root", "toor", "admin123", ""):
                    async with client.post(
                        f"http://127.0.0.1:{web_port}/login",
                        data={"username": "root", "password": pw},
                    ) as resp:
                        assert resp.status == 401
        finally:
            await ssh_handle.close()
            await web_runner.cleanup()

    try:
        asyncio.run(scenario())
        assert controller.allocate_calls == []
        decisions = [e for e in publisher.events if e.type == EventType.GATE_DECISION]
        assert len(decisions) == 8
        assert all(d.payload["decision"] == "deny" for d in decisions)
        assert all(d.payload["reason"] == "denied_user" for d in decisions)
    finally:
        store.close()


def test_redteam_scanner_probes_and_static_path_traversal_allocate_nothing(
    tmp_path: Path,
) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()
    controller = SpyController()
    gate = Gate(
        policy=policy, auth_check=store.check_auth, allocator=controller.allocate
    )

    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("TOP-SECRET", encoding="utf-8")
    static_dir = tmp_path / "static"
    static_dir.mkdir()
    (static_dir / "style.css").write_text("body {}", encoding="utf-8")

    async def scenario() -> None:
        web_runner, web_port = await _start_edge_web(
            gate, store, WebProxyConfig(static_dir=static_dir), publisher
        )
        base = f"http://127.0.0.1:{web_port}"
        try:
            async with ClientSession() as client:
                for probe in ("/wp-login.php", "/phpmyadmin", "/.git/config"):
                    async with client.get(f"{base}{probe}") as r:
                        assert r.status == 404
                        assert r.headers["Server"] == DEFAULT_SERVER_HEADER

                for protected in ("/", "/customers", "/admin", "/orders", "/invoices"):
                    async with client.get(
                        f"{base}{protected}", allow_redirects=False
                    ) as r:
                        assert r.status == 302
                        assert r.headers["Location"] == "/login"

                for traversal in (
                    "/static/../../secret.txt",
                    "/static/%2e%2e/secret.txt",
                    "/static/..%2fsecret.txt",
                ):
                    async with client.get(f"{base}{traversal}") as r:
                        assert r.status == 404
                        assert "TOP-SECRET" not in await r.text()
        finally:
            await web_runner.cleanup()

    try:
        asyncio.run(scenario())
        assert controller.allocate_calls == []
    finally:
        store.close()


def test_redteam_oversized_post_body_is_safe_and_truncated_to_4kib(
    tmp_path: Path,
) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()
    controller = SpyController()
    gate = Gate(
        policy=policy, auth_check=store.check_auth, allocator=controller.allocate
    )
    huge_payload = "username=admin&password=" + ("A" * 100_000)

    async def scenario() -> None:
        web_runner, web_port = await _start_edge_web(
            gate, store, WebProxyConfig(), publisher
        )
        try:
            async with (
                ClientSession() as client,
                client.post(
                    f"http://127.0.0.1:{web_port}/login",
                    data=huge_payload,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                ) as resp,
            ):
                assert resp.status == 401
        finally:
            await web_runner.cleanup()

    try:
        asyncio.run(scenario())
        assert controller.allocate_calls == []
        post_events = [e for e in publisher.events if e.type == EventType.WEB_POST_BODY]
        assert len(post_events) == 1
        assert len(post_events[0].payload["body"].encode("utf-8")) == 4096
    finally:
        store.close()


def test_redteam_tampered_session_cookie_and_expired_env_cred_rejected(
    tmp_path: Path,
) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()
    proxy_key = asyncssh.generate_private_key("ssh-ed25519")
    proxy_pub = asyncssh.import_public_key(proxy_key.export_public_key())

    async def scenario() -> None:
        ssh_backend, ssh_backend_port = await _start_mock_ssh_backend(proxy_pub)
        controller = SpyController(ssh_port=ssh_backend_port)
        gate = Gate(
            policy=policy,
            auth_check=store.check_auth,
            allocator=controller.allocate,
            destroyer=controller.destroy,
            expire_identity=store.expire_identity,
        )
        web_runner, web_port = await _start_edge_web(
            gate, store, WebProxyConfig(), publisher
        )
        ssh_handle = await start_ssh_proxy(
            gate=gate,
            config=SSHProxyConfig(
                host="127.0.0.1",
                port=0,
                server_host_key=tmp_path / "host_key",
                proxy_client_key=proxy_key,
            ),
            publisher=publisher,
        )
        base = f"http://127.0.0.1:{web_port}"
        try:
            async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
                # Forged session cookie cannot bypass Gate
                async with client.get(
                    f"{base}/customers",
                    headers={"Cookie": "vessara_edge_sid=forged-session-id"},
                    allow_redirects=False,
                ) as resp:
                    assert resp.status == 302
                    assert resp.headers["Location"] == "/login"
                assert controller.allocate_calls == []

                # Issue /.env cred, use once on SSH, disconnect -> expired on both doors
                async with client.get(f"{base}/.env") as env_resp:
                    assert VISITOR_COOKIE_NAME in env_resp.cookies
                    env_text = await env_resp.text()
                pw = next(
                    line.split("=", 1)[1]
                    for line in env_text.splitlines()
                    if line.startswith("DEPLOY_PASSWORD=")
                )

            async with asyncssh.connect(
                "127.0.0.1",
                port=ssh_handle.port,
                username="deploy",
                password=pw,
                known_hosts=None,
            ) as conn:
                res = await conn.run("id", check=True)
                assert res.stdout.strip() == "deploy:id"
            await ssh_handle.wait_teardowns()

            with pytest.raises(asyncssh.PermissionDenied):
                await asyncssh.connect(
                    "127.0.0.1",
                    port=ssh_handle.port,
                    username="deploy",
                    password=pw,
                    known_hosts=None,
                )
            async with (
                ClientSession() as client,
                client.post(
                    f"{base}/login", data={"username": "deploy", "password": pw}
                ) as login_resp,
            ):
                assert login_resp.status == 401
            assert len(controller.allocate_calls) == 1
            assert controller.destroy_calls == ["decoy-rt-0001"]
        finally:
            await ssh_handle.close()
            await web_runner.cleanup()
            ssh_backend.close()
            await ssh_backend.wait_closed()

    try:
        asyncio.run(scenario())
    finally:
        store.close()


def test_redteam_two_concurrent_sessions_enforce_container_cap_and_recover(
    tmp_path: Path,
) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()
    proxy_key = asyncssh.generate_private_key("ssh-ed25519")
    proxy_pub = asyncssh.import_public_key(proxy_key.export_public_key())

    async def scenario() -> None:
        ssh_backend, ssh_backend_port = await _start_mock_ssh_backend(proxy_pub)
        controller = SpyController(ssh_port=ssh_backend_port)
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
                proxy_client_key=proxy_key,
            ),
            publisher=publisher,
        )
        try:
            conn1 = await asyncssh.connect(
                "127.0.0.1",
                port=handle.port,
                username="admin",
                password="admin123",
                known_hosts=None,
            )
            conn2 = await asyncssh.connect(
                "127.0.0.1",
                port=handle.port,
                username="deploy",
                password="deploy2024",
                known_hosts=None,
            )
            try:
                r1, r2 = await asyncio.gather(
                    conn1.run("whoami", check=True),
                    conn2.run("whoami", check=True),
                )
                assert r1.stdout.strip() == "admin:whoami"
                assert r2.stdout.strip() == "deploy:whoami"
                assert len(controller.allocate_calls) == 2

                # 3rd concurrent distinct container hits max_containers=2
                with pytest.raises(asyncssh.PermissionDenied):
                    await asyncssh.connect(
                        "127.0.0.1",
                        port=handle.port,
                        username="backup",
                        password="backup",
                        known_hosts=None,
                    )
                assert len(controller.allocate_calls) == 2
            finally:
                conn1.close()
                await conn1.wait_closed()

            # Wait briefly for conn1 disconnect teardown to destroy container 1
            for _ in range(40):
                if "decoy-rt-0001" in controller.destroy_calls:
                    break
                await asyncio.sleep(0.05)
            assert "decoy-rt-0001" in controller.destroy_calls

            # Slot freed -> 3rd login succeeds cleanly while conn2 is still open
            async with asyncssh.connect(
                "127.0.0.1",
                port=handle.port,
                username="backup",
                password="backup",
                known_hosts=None,
            ) as conn3:
                r3 = await conn3.run("id", check=True)
                assert r3.stdout.strip() == "backup:id"

            conn2.close()
            await conn2.wait_closed()
            await handle.wait_teardowns()
            assert len(controller.destroy_calls) == 3
        finally:
            await handle.close()
            ssh_backend.close()
            await ssh_backend.wait_closed()

    try:
        asyncio.run(scenario())
        cap_events = [
            e for e in publisher.events if e.type == EventType.CAPACITY_DENIED
        ]
        assert len(cap_events) == 1
        assert cap_events[0].payload["error_code"] == "container_cap"
    finally:
        store.close()


def test_redteam_brain_failure_terminates_active_ssh_and_web_sessions(
    tmp_path: Path,
) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    ssh_publisher = AsyncInMemoryEventPublisher()
    web_publisher = AsyncInMemoryEventPublisher()
    proxy_key = asyncssh.generate_private_key("ssh-ed25519")
    proxy_pub = asyncssh.import_public_key(proxy_key.export_public_key())

    async def failing_probe() -> bool:
        return False

    async def scenario() -> None:
        ssh_backend, ssh_backend_port = await _start_mock_ssh_backend(proxy_pub)
        web_backend, web_backend_port = await _start_mock_web_backend()
        controller = SpyController(
            http_port=web_backend_port, ssh_port=ssh_backend_port
        )
        gate = Gate(
            policy=policy,
            auth_check=store.check_auth,
            allocator=controller.allocate,
            destroyer=controller.destroy,
            expire_identity=store.expire_identity,
        )
        ssh_handle = await start_ssh_proxy(
            gate=gate,
            config=SSHProxyConfig(
                host="127.0.0.1",
                port=0,
                server_host_key=tmp_path / "host_key",
                proxy_client_key=proxy_key,
                brain_check_interval_s=0.03,
                brain_failure_threshold=3,
            ),
            publisher=ssh_publisher,
            brain_probe=failing_probe,
        )
        web_runner, web_port = await _start_edge_web(
            gate,
            store,
            WebProxyConfig(
                container_http_port=web_backend_port,
                brain_check_interval_s=0.03,
                brain_failure_threshold=3,
            ),
            web_publisher,
            brain_probe=failing_probe,
        )
        try:
            # Start active SSH interactive shell + active Web session
            ssh_conn = await asyncssh.connect(
                "127.0.0.1",
                port=ssh_handle.port,
                username="admin",
                password="admin123",
                known_hosts=None,
            )
            ssh_proc = await ssh_conn.create_process(term_type="xterm")
            await asyncio.wait_for(ssh_proc.stdout.read(32), timeout=2.0)

            async with (
                ClientSession(cookie_jar=CookieJar(unsafe=True)) as web_client,
                web_client.post(
                    f"http://127.0.0.1:{web_port}/login",
                    data={"username": "admin", "password": "admin123"},
                    allow_redirects=False,
                ) as login_resp,
            ):
                assert login_resp.status == 302

            # Wait for 3 consecutive failed brain probes (~0.09s) -> both terminate
            await asyncio.wait_for(ssh_conn.wait_closed(), timeout=2.0)
            await ssh_handle.wait_teardowns()
            for _ in range(40):
                if len(controller.destroy_calls) == 2:
                    break
                await asyncio.sleep(0.03)
            assert set(controller.destroy_calls) == {"decoy-rt-0001", "decoy-rt-0002"}
        finally:
            await ssh_handle.close()
            await web_runner.cleanup()
            ssh_backend.close()
            await web_backend.cleanup()
            await ssh_backend.wait_closed()

    try:
        asyncio.run(scenario())
        ssh_ended = [
            e for e in ssh_publisher.events if e.type == EventType.SESSION_ENDED
        ]
        web_ended = [
            e for e in web_publisher.events if e.type == EventType.SESSION_ENDED
        ]
        assert len(ssh_ended) == 1
        assert ssh_ended[0].payload["reason"] == "brain_error"
        assert len(web_ended) == 1
        assert web_ended[0].payload["reason"] == "brain_error"
    finally:
        store.close()


def test_redteam_rate_limit_blocks_brute_force_across_both_doors(
    tmp_path: Path,
) -> None:
    policy = load_gate_policy().model_copy(deep=True)
    policy.rate_limit.exempt_ips = []
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()
    proxy_key = asyncssh.generate_private_key("ssh-ed25519")
    controller = SpyController()
    gate = Gate(
        policy=policy, auth_check=store.check_auth, allocator=controller.allocate
    )

    async def scenario() -> None:
        web_runner, web_port = await _start_edge_web(
            gate, store, WebProxyConfig(), publisher
        )
        ssh_handle = await start_ssh_proxy(
            gate=gate,
            config=SSHProxyConfig(
                host="127.0.0.1",
                port=0,
                server_host_key=tmp_path / "host_key",
                proxy_client_key=proxy_key,
            ),
            publisher=publisher,
        )
        try:
            async with ClientSession() as client:
                for _ in range(21):
                    async with client.post(
                        f"http://127.0.0.1:{web_port}/login",
                        data={"username": "admin", "password": "wrong"},
                    ) as resp:
                        assert resp.status == 401

                # Even valid credentials are blocked on Web and SSH once IP is blocked
                async with client.post(
                    f"http://127.0.0.1:{web_port}/login",
                    data={"username": "admin", "password": "admin123"},
                ) as blocked_web:
                    assert blocked_web.status == 401

            with pytest.raises(asyncssh.PermissionDenied):
                await asyncssh.connect(
                    "127.0.0.1",
                    port=ssh_handle.port,
                    username="admin",
                    password="admin123",
                    known_hosts=None,
                    preferred_auth=["password"],
                )
        finally:
            await ssh_handle.close()
            await web_runner.cleanup()

    try:
        asyncio.run(scenario())
        assert controller.allocate_calls == []
        blocked = [e for e in publisher.events if e.type == EventType.IP_BLOCKED]
        assert len(blocked) == 1
        decisions = [e for e in publisher.events if e.type == EventType.GATE_DECISION]
        assert decisions[-2].payload["reason"] == "rate_limited"
        assert decisions[-1].payload["reason"] == "rate_limited"
    finally:
        store.close()
