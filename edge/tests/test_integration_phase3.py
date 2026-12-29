"""Phase 3 cross-component integration tests (owner: Security A).

Verifies Security A's Edge proxies and Registry against the real teammate
components merged on main:
1. observability.ingest + db + seen + alerts (sessions.db, 0 dead letters,
   seen_ledger, cred-<identity_id> honeytoken registration, and alert trigger).
2. brain.api.create_app GET /health -> edge.brain_guard -> clean brain_error
   teardown on active SSH and Web sessions.
3. decoy.app.create_app real Flask portal behind edge.web_proxy (skipped when
   flask is not installed in the current venv).
"""

import asyncio
import json
import shutil
import threading
from pathlib import Path

import asyncssh
import httpx
import pytest
from aiohttp import ClientSession, CookieJar, web
from fastapi.testclient import TestClient

from brain.api import create_app as create_brain_app
from common.events import Door, Event, EventType
from edge.events import AsyncInMemoryEventPublisher
from edge.gate import AllocationResult, DestroyResult, Gate, HttpRegistryAuthClient
from edge.ssh_proxy import SSHProxyConfig, start_ssh_proxy
from edge.web_proxy import (
    DEFAULT_SERVER_HEADER,
    SESSION_COOKIE_NAME,
    WebProxyConfig,
    build_web_app,
)
from observability import db as obs_db
from observability.ingest import STREAM_EVENTS, handle_message
from registry.main import create_app as create_registry_app
from registry.models import AuthCheckRequest
from registry.policy import load_gate_policy
from registry.store import RegistryStore


class SpyController:
    """In-memory controller double tracking allocations and destroys."""

    def __init__(self, http_port: int = 80, ssh_port: int = 22) -> None:
        self.http_port = http_port
        self.ssh_port = ssh_port
        self.allocate_calls: list[str] = []
        self.destroy_calls: list[str] = []

    def allocate(self, identity_id: str) -> AllocationResult:
        self.allocate_calls.append(identity_id)
        idx = len(self.allocate_calls)
        return AllocationResult(
            container_id=f"decoy-int-{idx:04d}",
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
        return web.HTTPFound("/")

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
    issue_credential,
    record_signals,
    config: WebProxyConfig,
    publisher: AsyncInMemoryEventPublisher,
    brain_probe=None,
) -> tuple[web.AppRunner, int]:
    app = build_web_app(
        gate=gate,
        issue_credential=issue_credential,
        config=config,
        publisher=publisher,
        record_signals=record_signals,
        brain_probe=brain_probe,
    )
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    return runner, int(site._server.sockets[0].getsockname()[1])


def test_edge_and_registry_events_ingest_cleanly_into_observability_db(
    tmp_path: Path,
) -> None:
    """Real Registry + Edge events ingest into observability sessions.db cleanly."""
    policy = load_gate_policy()
    registry_events: list[Event] = []
    web_publisher = AsyncInMemoryEventPublisher()
    ssh_publisher = AsyncInMemoryEventPublisher()
    proxy_key = asyncssh.generate_private_key("ssh-ed25519")
    proxy_pub = asyncssh.import_public_key(proxy_key.export_public_key())

    registry_app = create_registry_app(
        db_path=tmp_path / "registry.db",
        on_event=registry_events.append,
    )

    with TestClient(registry_app) as reg_http:
        auth_client = HttpRegistryAuthClient(client=reg_http)
        deploy_identity_id = ""
        gen_password = ""

        async def scenario() -> None:
            nonlocal deploy_identity_id, gen_password
            ssh_backend, ssh_port = await _start_mock_ssh_backend(proxy_pub)
            web_backend, web_port = await _start_mock_web_backend()
            controller = SpyController(http_port=web_port, ssh_port=ssh_port)
            gate = Gate(
                policy=policy,
                auth_check=auth_client,
                allocator=controller.allocate,
                destroyer=controller.destroy,
                expire_identity=auth_client.expire_identity,
            )
            ssh_handle = await start_ssh_proxy(
                gate=gate,
                config=SSHProxyConfig(
                    host="127.0.0.1",
                    port=0,
                    server_host_key=tmp_path / "host_key",
                    proxy_client_key=proxy_key,
                ),
                publisher=ssh_publisher,
            )
            web_runner, proxy_web_port = await _start_edge_web(
                gate,
                auth_client.issue_credential,
                auth_client.record_signals,
                WebProxyConfig(container_http_port=web_port),
                web_publisher,
            )
            base = f"http://127.0.0.1:{proxy_web_port}"
            try:
                async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
                    # Pre-auth probes
                    async with client.get(f"{base}/robots.txt") as r:
                        assert r.status == 200
                    async with client.get(f"{base}/login") as r:
                        assert r.status == 200
                    async with client.get(f"{base}/wp-admin") as r:
                        assert r.status == 404

                    # Issue generated deploy credential via /.env
                    async with client.get(f"{base}/.env") as r:
                        assert r.status == 200
                        env_body = await r.text()
                    gen_password = next(
                        line.split("=", 1)[1]
                        for line in env_body.splitlines()
                        if line.startswith("DEPLOY_PASSWORD=")
                    )

                    # Generated deploy credential is SSH-only -> denied on Web
                    async with client.post(
                        f"{base}/login",
                        data={"username": "deploy", "password": gen_password},
                        allow_redirects=False,
                    ) as r:
                        assert r.status == 401
                        assert SESSION_COOKIE_NAME not in r.cookies

                    # Admin logs in on Web and browses /customers?q=acme
                    async with client.post(
                        f"{base}/login",
                        data={"username": "admin", "password": "admin123"},
                        allow_redirects=False,
                    ) as r:
                        assert r.status == 302
                    async with client.get(f"{base}/customers?q=acme") as r:
                        assert r.status == 200

                # Attacker pivots to SSH using generated deploy password
                async with asyncssh.connect(
                    "127.0.0.1",
                    port=ssh_handle.port,
                    username="deploy",
                    password=gen_password,
                    known_hosts=None,
                ) as conn:
                    res1 = await conn.run("ls /opt/backups", check=True)
                    assert "deploy:ls /opt/backups" in res1.stdout
                    res2 = await conn.run("cat /home/deploy/HANDOVER.txt", check=True)
                    assert "deploy:cat /home/deploy/HANDOVER.txt" in res2.stdout
                await handle_wait_teardowns(ssh_handle)
            finally:
                await ssh_handle.close()
                await web_runner.cleanup()
                ssh_backend.close()
                await web_backend.cleanup()
                await ssh_backend.wait_closed()

        asyncio.run(scenario())

        auth_res = auth_client(
            AuthCheckRequest(
                username="deploy",
                password=gen_password,
                door="ssh",
                source_ip="127.0.0.1",
            )
        )
        # Credential was expired during SSH teardown, so read identity from event
        cred_events = [
            e for e in registry_events if e.type == EventType.CREDENTIAL_ISSUED
        ]
        assert len(cred_events) == 1
        assert auth_res.allowed is False
        deploy_identity_id = cred_events[0].identity_id or ""
        assert deploy_identity_id

    all_events = [*registry_events, *web_publisher.events, *ssh_publisher.events]
    sessions_db = tmp_path / "sessions.db"
    conn = obs_db.connect(str(sessions_db))
    try:
        for ev in all_events:
            outcome = handle_message(
                conn, {"data": ev.model_dump_json()}, STREAM_EVENTS
            )
            assert outcome == "stored", (
                f"unexpected ingest outcome for {ev.type}: {outcome}"
            )
        conn.commit()

        dead_count = conn.execute("SELECT COUNT(*) FROM dead_letters").fetchone()[0]
        assert dead_count == 0

        stored_count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        assert stored_count == len(all_events)

        # Ensure ssh_auth_attempt events never persist plaintext passwords
        ssh_auth_rows = conn.execute(
            "SELECT payload FROM events WHERE type = ?",
            (EventType.SSH_AUTH_ATTEMPT.value,),
        ).fetchall()
        assert len(ssh_auth_rows) == 1
        ssh_payload = json.loads(ssh_auth_rows[0][0])
        assert "password" not in ssh_payload
        assert gen_password not in ssh_auth_rows[0][0]
        assert "admin123" not in ssh_auth_rows[0][0]

        seen_rows = conn.execute(
            "SELECT kind, path, query, status_code FROM seen_ledger"
        ).fetchall()
        seen_tuples = {tuple(r) for r in seen_rows}
        assert ("web_page", "/customers", "q=acme", 200) in seen_tuples
        assert ("ssh_listed", "/opt/backups", None, None) in seen_tuples
        assert ("ssh_read", "/home/deploy/HANDOVER.txt", None, None) in seen_tuples

        token_ids = {
            r[0] for r in conn.execute("SELECT token_id FROM honeytokens").fetchall()
        }
        assert f"cred-{deploy_identity_id}" in token_ids

        alert_rows = conn.execute("SELECT kind, detail FROM alerts").fetchall()
        assert len(alert_rows) >= 1
    finally:
        conn.close()


async def handle_wait_teardowns(ssh_handle) -> None:
    await ssh_handle.wait_teardowns()


def test_brain_guard_terminates_active_sessions_when_real_brain_api_unhealthy(
    tmp_path: Path,
) -> None:
    """Real brain.api GET /health 503 triggers brain_error teardown on SSH & Web."""
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    ssh_publisher = AsyncInMemoryEventPublisher()
    web_publisher = AsyncInMemoryEventPublisher()
    proxy_key = asyncssh.generate_private_key("ssh-ed25519")
    proxy_pub = asyncssh.import_public_key(proxy_key.export_public_key())

    state = {"healthy": True}
    brain_app = create_brain_app(health_check=lambda: state["healthy"])

    async def scenario() -> None:
        ssh_backend, ssh_port = await _start_mock_ssh_backend(proxy_pub)
        web_backend, web_port = await _start_mock_web_backend()
        controller = SpyController(http_port=web_port, ssh_port=ssh_port)
        gate = Gate(
            policy=policy,
            auth_check=store.check_auth,
            allocator=controller.allocate,
            destroyer=controller.destroy,
            expire_identity=store.expire_identity,
        )
        transport = httpx.ASGITransport(app=brain_app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://brain.test"
        ) as brain_client:

            async def probe() -> bool:
                resp = await brain_client.get("/health")
                return resp.status_code == 200

            ssh_handle = await start_ssh_proxy(
                gate=gate,
                config=SSHProxyConfig(
                    host="127.0.0.1",
                    port=0,
                    server_host_key=tmp_path / "host_key",
                    proxy_client_key=proxy_key,
                    brain_health_url="http://brain.test/health",
                    brain_check_interval_s=0.02,
                    brain_failure_threshold=2,
                ),
                publisher=ssh_publisher,
                brain_probe=probe,
            )
            web_runner, proxy_web_port = await _start_edge_web(
                gate,
                store.issue_credential,
                store.record_signals,
                WebProxyConfig(
                    container_http_port=web_port,
                    brain_health_url="http://brain.test/health",
                    brain_check_interval_s=0.02,
                    brain_failure_threshold=2,
                ),
                web_publisher,
                brain_probe=probe,
            )
            try:
                ssh_conn = await asyncssh.connect(
                    "127.0.0.1",
                    port=ssh_handle.port,
                    username="deploy",
                    password="deploy2024",
                    known_hosts=None,
                )
                ssh_proc = await ssh_conn.create_process(term_type="xterm")
                await asyncio.wait_for(ssh_proc.stdout.read(32), timeout=2.0)

                async with (
                    ClientSession(cookie_jar=CookieJar(unsafe=True)) as web_client,
                    web_client.post(
                        f"http://127.0.0.1:{proxy_web_port}/login",
                        data={"username": "admin", "password": "admin123"},
                        allow_redirects=False,
                    ) as login_resp,
                ):
                    assert login_resp.status == 302

                # While GET /health returns 200, sessions remain alive
                await asyncio.sleep(0.08)
                assert controller.destroy_calls == []

                # Flip GET /health -> 503 unhealthy -> both proxies tear down
                state["healthy"] = False
                await asyncio.wait_for(ssh_conn.wait_closed(), timeout=2.0)
                await ssh_handle.wait_teardowns()
                for _ in range(50):
                    if len(controller.destroy_calls) == 2:
                        break
                    await asyncio.sleep(0.02)
                assert set(controller.destroy_calls) == {
                    "decoy-int-0001",
                    "decoy-int-0002",
                }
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
        assert ssh_ended[0].door == Door.SSH
        assert ssh_ended[0].payload["reason"] == "brain_error"
        assert len(web_ended) == 1
        assert web_ended[0].door == Door.WEB
        assert web_ended[0].payload["reason"] == "brain_error"
    finally:
        store.close()


def test_web_proxy_against_real_flask_decoy_portal(tmp_path: Path) -> None:
    """Real Flask decoy portal proxied through edge.web_proxy with byte parity."""
    pytest.importorskip("flask")
    from werkzeug.serving import make_server

    from decoy.app import create_app as create_decoy_app
    from decoy.image.build_seed import build_seed

    seed_dir = tmp_path / "seed"
    seed_dir.mkdir()
    db_path = seed_dir / "portal.db"
    sync_path = seed_dir / "sync_status.json"
    manifest_path = seed_dir / "manifest.json"
    build_seed(
        db_path,
        sync_path,
        manifest_path,
        admin_password="admin123",
        gate_path=None,
    )
    sync_copy = tmp_path / "sync_status.json"
    shutil.copyfile(sync_path, sync_copy)
    flask_app = create_decoy_app(
        {
            "DB_PATH": str(db_path),
            "SYNC_STATUS_PATH": str(sync_copy),
            "SECRET_KEY": "edge-phase3-integration-secret",
        }
    )
    server = make_server("127.0.0.1", 0, flask_app, threaded=True)
    flask_port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()
    controller = SpyController(http_port=flask_port)
    gate = Gate(
        policy=policy,
        auth_check=store.check_auth,
        allocator=controller.allocate,
        destroyer=controller.destroy,
        expire_identity=store.expire_identity,
    )

    async def scenario() -> None:
        proxy_runner, proxy_port = await _start_edge_web(
            gate,
            store.issue_credential,
            store.record_signals,
            WebProxyConfig(container_http_port=flask_port),
            publisher,
        )
        direct_base = f"http://127.0.0.1:{flask_port}"
        proxy_base = f"http://127.0.0.1:{proxy_port}"
        try:
            async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
                # Byte-for-byte parity on pre-auth /login and 404
                async with (
                    client.get(f"{direct_base}/login") as direct_login,
                    client.get(f"{proxy_base}/login") as proxy_login,
                ):
                    assert proxy_login.status == 200
                    assert await proxy_login.read() == await direct_login.read()
                    assert proxy_login.headers["Server"] == DEFAULT_SERVER_HEADER

                async with (
                    client.get(f"{direct_base}/does-not-exist") as direct_404,
                    client.get(f"{proxy_base}/does-not-exist") as proxy_404,
                ):
                    assert direct_404.status == 404
                    assert proxy_404.status == 404
                    assert await proxy_404.read() == await direct_404.read()

                async with client.get(f"{proxy_base}/static/style.css") as r:
                    assert r.status == 200
                async with client.get(f"{proxy_base}/static/logo.svg") as r:
                    assert r.status == 200
                assert controller.allocate_calls == []

                # Authenticated login and protected portal navigation
                async with client.post(
                    f"{proxy_base}/login",
                    data={"username": "admin", "password": "admin123"},
                    allow_redirects=False,
                ) as login_resp:
                    assert login_resp.status == 302
                    assert login_resp.headers["Location"] == "/"
                    assert SESSION_COOKIE_NAME in login_resp.cookies

                for path in ("/", "/customers", "/orders", "/invoices", "/admin"):
                    async with client.get(f"{proxy_base}{path}") as r:
                        assert r.status == 200, (
                            f"expected 200 for {path}, got {r.status}"
                        )
        finally:
            await proxy_runner.cleanup()

    try:
        asyncio.run(scenario())
    finally:
        server.shutdown()
        thread.join(timeout=5.0)
        store.close()
