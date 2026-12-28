"""Tests for the Edge aiohttp web proxy and Web->SSH credential linking."""

import asyncio
from pathlib import Path

import asyncssh
from aiohttp import ClientSession, CookieJar, web

from common.events import EventType
from edge.events import AsyncInMemoryEventPublisher
from edge.gate import AllocationResult, DestroyResult, Gate
from edge.ssh_proxy import SSHProxyConfig, start_ssh_proxy
from edge.web_proxy import (
    DEFAULT_SERVER_HEADER,
    SESSION_COOKIE_NAME,
    VISITOR_COOKIE_NAME,
    WebProxyConfig,
    build_web_app,
)
from registry.models import AuthCheckRequest
from registry.policy import load_gate_policy
from registry.store import RegistryStore


class SpyController:
    """In-memory controller double recording allocate and destroy calls."""

    def __init__(self, http_port: int = 80, ssh_port: int = 22) -> None:
        self.http_port = http_port
        self.ssh_port = ssh_port
        self.allocate_calls: list[str] = []
        self.destroy_calls: list[str] = []

    def allocate(self, identity_id: str) -> AllocationResult:
        self.allocate_calls.append(identity_id)
        idx = len(self.allocate_calls)
        return AllocationResult(
            container_id=f"decoy-web-{idx:04d}",
            ip="127.0.0.1",
            ssh_port=self.ssh_port,
            reused=False,
        )

    def destroy(self, container_id: str) -> DestroyResult:
        self.destroy_calls.append(container_id)
        return DestroyResult(destroyed=True, diff_saved=True)


async def _start_mock_upstream_web() -> tuple[
    web.AppRunner, int, list[tuple[str, str, bytes]]
]:
    """Start an in-process mock Flask container HTTP backend."""
    received: list[tuple[str, str, bytes]] = []

    async def login_post(request: web.Request) -> web.Response:
        body = await request.read()
        received.append((request.method, request.path_qs, body))
        resp = web.HTTPFound("/customers")
        resp.set_cookie("flask_session", "signed-demo-cookie", httponly=True, path="/")
        return resp

    async def customers_get(request: web.Request) -> web.Response:
        received.append((request.method, request.path_qs, b""))
        cookie = request.headers.get("Cookie", "")
        return web.Response(
            text=f"customers:q={request.query.get('q', '')}:cookie={cookie}",
            headers={"Server": "Werkzeug/3.0"},
        )

    async def logout_get(request: web.Request) -> web.Response:
        received.append((request.method, request.path_qs, b""))
        return web.HTTPFound("/login")

    app = web.Application()
    app.router.add_post("/login", login_post)
    app.router.add_get("/customers", customers_get)
    app.router.add_get("/logout", logout_get)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = int(site._server.sockets[0].getsockname()[1])
    return runner, port, received


async def _start_edge_web(
    gate: Gate,
    store: RegistryStore,
    config: WebProxyConfig,
    publisher: AsyncInMemoryEventPublisher,
) -> tuple[web.AppRunner, int]:
    app = build_web_app(
        gate=gate,
        issue_credential=store.issue_credential,
        config=config,
        publisher=publisher,
        record_signals=store.record_signals,
    )
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = int(site._server.sockets[0].getsockname()[1])
    return runner, port


def test_pre_allocation_probes_allocate_nothing(tmp_path: Path) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()
    controller = SpyController()
    gate = Gate(
        policy=policy,
        auth_check=store.check_auth,
        allocator=controller.allocate,
        destroyer=controller.destroy,
        expire_identity=store.expire_identity,
    )
    static_dir = tmp_path / "static"
    static_dir.mkdir()
    (static_dir / "app.css").write_text("body { color: #222; }", encoding="utf-8")

    async def scenario() -> None:
        proxy_runner, proxy_port = await _start_edge_web(
            gate, store, WebProxyConfig(static_dir=static_dir), publisher
        )
        base = f"http://127.0.0.1:{proxy_port}"
        try:
            async with ClientSession() as client:
                async with client.get(f"{base}/robots.txt") as r:
                    assert r.status == 200
                    assert "Disallow: /admin" in await r.text()
                    assert r.headers["Server"] == DEFAULT_SERVER_HEADER

                async with client.get(f"{base}/login") as r:
                    assert r.status == 200
                    html = await r.text()
                    assert "Vessara" in html
                    assert "csrf" not in html.lower()
                    assert r.headers["Server"] == DEFAULT_SERVER_HEADER

                async with client.get(f"{base}/customers", allow_redirects=False) as r:
                    assert r.status == 302
                    assert r.headers["Location"] == "/login"

                async with client.get(f"{base}/wp-admin") as r:
                    assert r.status == 404
                    assert "404" in await r.text()

                async with client.get(f"{base}/static/app.css") as r:
                    assert r.status == 200
                    assert "color: #222" in await r.text()

                async with client.get(f"{base}/static/missing.css") as r:
                    assert r.status == 404

            assert controller.allocate_calls == []
        finally:
            await proxy_runner.cleanup()

    try:
        asyncio.run(scenario())
        assert len(publisher.events) == 6
        assert all(e.type == EventType.WEB_REQUEST for e in publisher.events)
        assert all(e.payload["proxied"] is False for e in publisher.events)
    finally:
        store.close()


def test_env_issues_and_persists_credential_idempotently_without_allocation(
    tmp_path: Path,
) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()
    controller = SpyController()
    gate = Gate(
        policy=policy,
        auth_check=store.check_auth,
        allocator=controller.allocate,
        destroyer=controller.destroy,
        expire_identity=store.expire_identity,
    )

    def _extract_pw(env_body: str) -> str:
        for line in env_body.splitlines():
            if line.startswith("DEPLOY_PASSWORD="):
                return line.split("=", 1)[1]
        raise AssertionError("DEPLOY_PASSWORD missing")

    async def scenario() -> None:
        proxy_runner, proxy_port = await _start_edge_web(
            gate, store, WebProxyConfig(), publisher
        )
        base = f"http://127.0.0.1:{proxy_port}"
        try:
            async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client1:
                async with client1.get(f"{base}/.env") as r1:
                    assert r1.status == 200
                    assert VISITOR_COOKIE_NAME in r1.cookies
                    body1 = await r1.text()
                async with client1.get(f"{base}/.env") as r2:
                    assert r2.status == 200
                    body2 = await r2.text()
                assert body1 == body2
                pw1 = _extract_pw(body1)
                assert len(pw1) == policy.generated_credentials.password_length

            async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client2:
                async with client2.get(f"{base}/.env") as r3:
                    assert r3.status == 200
                    pw2 = _extract_pw(await r3.text())
                assert pw2 != pw1

            assert controller.allocate_calls == []
        finally:
            await proxy_runner.cleanup()

    try:
        asyncio.run(scenario())
        assert [e.type for e in publisher.events] == [EventType.WEB_REQUEST] * 3
        assert publisher.events[0].identity_id is not None
        assert publisher.events[1].identity_id == publisher.events[0].identity_id
        assert publisher.events[2].identity_id != publisher.events[0].identity_id
    finally:
        store.close()


def test_failed_login_captures_post_body_and_allocates_nothing(
    tmp_path: Path,
) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()
    controller = SpyController()
    gate = Gate(
        policy=policy,
        auth_check=store.check_auth,
        allocator=controller.allocate,
        destroyer=controller.destroy,
        expire_identity=store.expire_identity,
    )

    async def scenario() -> None:
        proxy_runner, proxy_port = await _start_edge_web(
            gate, store, WebProxyConfig(), publisher
        )
        base = f"http://127.0.0.1:{proxy_port}"
        try:
            async with ClientSession() as client:
                async with client.post(
                    f"{base}/login", data={"username": "root", "password": "root"}
                ) as r1:
                    assert r1.status == 401
                async with client.post(
                    f"{base}/login", data={"username": "admin", "password": "wrong"}
                ) as r2:
                    assert r2.status == 401
            assert controller.allocate_calls == []
        finally:
            await proxy_runner.cleanup()

    try:
        asyncio.run(scenario())
        assert [e.type for e in publisher.events] == [
            EventType.WEB_POST_BODY,
            EventType.GATE_DECISION,
            EventType.WEB_REQUEST,
            EventType.WEB_POST_BODY,
            EventType.GATE_DECISION,
            EventType.WEB_REQUEST,
        ]
        assert publisher.events[0].payload["body"] == "username=root&password=root"
        assert publisher.events[1].payload == {
            "decision": "deny",
            "reason": "denied_user",
            "username": "root",
            "credential_kind": None,
            "src_ip": "127.0.0.1",
        }
        assert publisher.events[2].payload["status_code"] == 401
        assert publisher.events[2].payload["gate_reason"] == "denied_user"
        assert "user_agent" in publisher.events[2].payload
        assert publisher.events[3].payload["body"] == "username=admin&password=wrong"
        assert publisher.events[4].payload["decision"] == "deny"
        assert publisher.events[4].payload["reason"] == "invalid_credentials"
        assert publisher.events[5].payload["gate_reason"] == "invalid_credentials"
    finally:
        store.close()


def test_valid_login_allocates_and_proxies_authenticated_requests(
    tmp_path: Path,
) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()

    async def scenario() -> None:
        upstream_runner, upstream_port, received = await _start_mock_upstream_web()
        controller = SpyController(http_port=upstream_port)
        gate = Gate(
            policy=policy,
            auth_check=store.check_auth,
            allocator=controller.allocate,
            destroyer=controller.destroy,
            expire_identity=store.expire_identity,
        )
        proxy_runner, proxy_port = await _start_edge_web(
            gate,
            store,
            WebProxyConfig(container_http_port=upstream_port),
            publisher,
        )
        base = f"http://127.0.0.1:{proxy_port}"
        try:
            async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
                async with client.post(
                    f"{base}/login",
                    data={"username": "admin", "password": "admin123"},
                    allow_redirects=False,
                ) as login_resp:
                    assert login_resp.status == 302
                    assert login_resp.headers["Location"] == "/customers"
                    assert SESSION_COOKIE_NAME in login_resp.cookies
                    assert "flask_session" in login_resp.cookies

                async with client.get(f"{base}/customers?q=Nile") as cust_resp:
                    assert cust_resp.status == 200
                    text = await cust_resp.text()
                    assert "customers:q=Nile:" in text
                    assert "flask_session=signed-demo-cookie" in text
                    assert SESSION_COOKIE_NAME not in text
                    assert cust_resp.headers["Server"] == DEFAULT_SERVER_HEADER

                # /.env and /robots.txt remain Edge-owned even while logged in
                async with client.get(f"{base}/.env") as env_resp:
                    assert env_resp.status == 200
                    assert "DEPLOY_PASSWORD=" in await env_resp.text()
                async with client.get(f"{base}/robots.txt") as robots_resp:
                    assert robots_resp.status == 200

            assert len(controller.allocate_calls) == 1
            assert received == [
                ("POST", "/login", b"username=admin&password=admin123"),
                ("GET", "/customers?q=Nile", b""),
            ]
        finally:
            await proxy_runner.cleanup()
            await upstream_runner.cleanup()

    try:
        asyncio.run(scenario())
        assert [e.type for e in publisher.events] == [
            EventType.WEB_POST_BODY,
            EventType.GATE_DECISION,
            EventType.SESSION_STARTED,
            EventType.WEB_REQUEST,
            EventType.WEB_REQUEST,
            EventType.WEB_REQUEST,
            EventType.WEB_REQUEST,
            EventType.SESSION_ENDED,
        ]
        assert publisher.events[1].payload == {
            "decision": "allow",
            "reason": "matched_bait_fixed",
            "username": "admin",
            "credential_kind": "bait_fixed",
            "src_ip": "127.0.0.1",
        }
        assert publisher.events[2].payload["container_id"] == "decoy-web-0001"
        assert publisher.events[3].payload["proxied"] is True
        assert publisher.events[4].payload["query"] == "q=Nile"
        assert publisher.events[4].payload["proxied"] is True
        assert publisher.events[4].session_id == publisher.events[3].session_id
        assert publisher.events[5].payload["proxied"] is False
        assert publisher.events[7].payload["reason"] == "client_disconnect"
        assert publisher.events[7].payload["duration_s"] >= 0.0
    finally:
        store.close()


def test_web_session_reaper_tears_down_expired_session(tmp_path: Path) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()

    async def scenario() -> None:
        upstream_runner, upstream_port, _ = await _start_mock_upstream_web()
        controller = SpyController(http_port=upstream_port)
        gate = Gate(
            policy=policy,
            auth_check=store.check_auth,
            allocator=controller.allocate,
            destroyer=controller.destroy,
            expire_identity=store.expire_identity,
        )
        proxy_runner, proxy_port = await _start_edge_web(
            gate,
            store,
            WebProxyConfig(
                container_http_port=upstream_port,
                reaper_interval_s=0.05,
                idle_timeout_override_s=0.1,
            ),
            publisher,
        )
        base = f"http://127.0.0.1:{proxy_port}"
        try:
            async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
                async with client.post(
                    f"{base}/login",
                    data={"username": "admin", "password": "admin123"},
                    allow_redirects=False,
                ) as login_resp:
                    assert login_resp.status == 302

                await asyncio.sleep(0.25)
                assert controller.destroy_calls == ["decoy-web-0001"]
        finally:
            await proxy_runner.cleanup()
            await upstream_runner.cleanup()

    try:
        asyncio.run(scenario())
        ended = [e for e in publisher.events if e.type == EventType.SESSION_ENDED]
        assert len(ended) == 1
        assert ended[0].payload["reason"] == "idle_timeout"
        assert ended[0].payload["duration_s"] >= 0.0
    finally:
        store.close()


def test_linked_env_credential_from_web_works_on_ssh(tmp_path: Path) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    web_publisher = AsyncInMemoryEventPublisher()
    ssh_publisher = AsyncInMemoryEventPublisher()
    proxy_client_key = asyncssh.generate_private_key("ssh-ed25519")
    proxy_pub_key = asyncssh.import_public_key(proxy_client_key.export_public_key())

    async def scenario() -> None:
        backend_host_key = asyncssh.generate_private_key("ssh-ed25519")

        class MockBackendServer(asyncssh.SSHServer):
            def public_key_auth_supported(self) -> bool:
                return True

            def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
                return username == "deploy" and key == proxy_pub_key

        async def handle_backend(process: asyncssh.SSHServerProcess[bytes]) -> None:
            process.stdout.write(b"deploy\n")
            process.exit(0)

        ssh_backend = await asyncssh.create_server(
            MockBackendServer,
            "127.0.0.1",
            0,
            server_host_keys=[backend_host_key],
            process_factory=handle_backend,
            encoding=None,
        )
        ssh_backend_port = int(ssh_backend.sockets[0].getsockname()[1])

        controller = SpyController(ssh_port=ssh_backend_port)
        gate = Gate(
            policy=policy,
            auth_check=store.check_auth,
            allocator=controller.allocate,
            destroyer=controller.destroy,
            expire_identity=store.expire_identity,
        )
        web_runner, web_port = await _start_edge_web(
            gate, store, WebProxyConfig(), web_publisher
        )
        ssh_handle = await start_ssh_proxy(
            gate=gate,
            config=SSHProxyConfig(
                host="127.0.0.1",
                port=0,
                server_host_key=tmp_path / "host_key",
                proxy_client_key=proxy_client_key,
            ),
            publisher=ssh_publisher,
        )

        try:
            async with (
                ClientSession(cookie_jar=CookieJar(unsafe=True)) as client,
                client.get(f"http://127.0.0.1:{web_port}/.env") as resp,
            ):
                assert resp.status == 200
                env_body = await resp.text()
            assert controller.allocate_calls == []

            password = ""
            for line in env_body.splitlines():
                if line.startswith("DEPLOY_PASSWORD="):
                    password = line.split("=", 1)[1]
            assert len(password) == policy.generated_credentials.password_length

            async with asyncssh.connect(
                "127.0.0.1",
                port=ssh_handle.port,
                username="deploy",
                password=password,
                known_hosts=None,
            ) as conn:
                res = await conn.run("whoami", check=True)
                assert res.stdout.strip() == "deploy"

            await ssh_handle.wait_teardowns()
            assert controller.destroy_calls == ["decoy-web-0001"]
        finally:
            await ssh_handle.close()
            await web_runner.cleanup()
            ssh_backend.close()
            await ssh_backend.wait_closed()

    try:
        asyncio.run(scenario())
        web_env_identity = web_publisher.events[0].identity_id
        ssh_auth_identity = next(
            e for e in ssh_publisher.events if e.type == EventType.SSH_AUTH_ATTEMPT
        ).identity_id
        assert web_env_identity is not None
        assert ssh_auth_identity == web_env_identity
        assert ssh_publisher.events[0].payload["credential_kind"] == "generated"
    finally:
        store.close()


def test_web_post_body_truncated_to_4kib_and_capacity_and_ip_blocked_events(
    tmp_path: Path,
) -> None:
    policy = load_gate_policy().model_copy(deep=True)
    policy.rate_limit.exempt_ips = []
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()

    def failing_allocate(_: str) -> AllocationResult:
        raise RuntimeError("pool empty")

    gate = Gate(policy=policy, auth_check=store.check_auth, allocator=failing_allocate)
    oversized_password = "x" * 6000

    async def scenario() -> None:
        proxy_runner, proxy_port = await _start_edge_web(
            gate, store, WebProxyConfig(), publisher
        )
        base = f"http://127.0.0.1:{proxy_port}"
        try:
            async with ClientSession() as client:
                # 1. Valid credentials with allocator failure + >4 KiB body
                async with client.post(
                    f"{base}/login",
                    data={"username": "admin", "password": "admin123"},
                    headers={"User-Agent": "EdgeAudit/1.0"},
                ) as cap_resp:
                    assert cap_resp.status == 401

                async with client.post(
                    f"{base}/login",
                    data={"username": "admin", "password": oversized_password},
                ) as big_resp:
                    assert big_resp.status == 401

                # 21 bad attempts to trigger >20 rate-limit block -> IP_BLOCKED
                for _ in range(21):
                    async with client.post(
                        f"{base}/login",
                        data={"username": "admin", "password": "wrong"},
                    ) as fail_resp:
                        assert fail_resp.status == 401
        finally:
            await proxy_runner.cleanup()

    try:
        asyncio.run(scenario())
        web_reqs = [e for e in publisher.events if e.type == EventType.WEB_REQUEST]
        assert web_reqs[0].payload["user_agent"] == "EdgeAudit/1.0"

        post_bodies = [e for e in publisher.events if e.type == EventType.WEB_POST_BODY]
        assert len(post_bodies[1].payload["body"].encode("utf-8")) == 4096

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


def test_web_proxy_records_tls_signals_and_flags_returner_on_login(
    tmp_path: Path,
) -> None:
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()

    async def scenario() -> None:
        upstream_runner, upstream_port, _ = await _start_mock_upstream_web()
        controller = SpyController(http_port=upstream_port)
        gate = Gate(
            policy=policy,
            auth_check=store.check_auth,
            allocator=controller.allocate,
            destroyer=controller.destroy,
            expire_identity=store.expire_identity,
        )
        proxy_runner, proxy_port = await _start_edge_web(
            gate,
            store,
            WebProxyConfig(container_http_port=upstream_port),
            publisher,
        )
        base = f"http://127.0.0.1:{proxy_port}"
        try:
            async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
                async with client.get(
                    f"{base}/.env",
                    headers={
                        "X-TLS-JA3": "ja3-demo-fp",
                        "User-Agent": "ReturnerTest/1.0",
                    },
                ) as env_resp:
                    assert env_resp.status == 200
                    env_body = await env_resp.text()

                password = next(
                    line.split("=", 1)[1]
                    for line in env_body.splitlines()
                    if line.startswith("DEPLOY_PASSWORD=")
                )

                async with client.post(
                    f"{base}/login",
                    data={"username": "deploy", "password": password},
                    headers={
                        "X-TLS-JA3": "ja3-demo-fp",
                        "User-Agent": "ReturnerTest/1.0",
                    },
                    allow_redirects=False,
                ) as deploy_login_resp:
                    assert deploy_login_resp.status == 401
                    assert SESSION_COOKIE_NAME not in deploy_login_resp.cookies
                assert controller.allocate_calls == []

                # Generated deploy credential still works on SSH and retains /.env signals
                ssh_auth = store.check_auth(
                    AuthCheckRequest(
                        username="deploy",
                        password=password,
                        door="ssh",
                        source_ip="127.0.0.1",
                    )
                )
                assert ssh_auth.allowed is True
                assert ssh_auth.is_returner is True
                deploy_ident = store.get_identity(ssh_auth.identity_id)
                assert deploy_ident is not None
                deploy_signals = {
                    (s.signal_kind, s.signal_value) for s in deploy_ident.signals
                }
                assert ("tls_fingerprint", "ja3-demo-fp") in deploy_signals
                assert ("user_agent", "ReturnerTest/1.0") in deploy_signals

                async with client.post(
                    f"{base}/login",
                    data={"username": "admin", "password": "admin123"},
                    headers={
                        "X-TLS-JA3": "ja3-demo-fp",
                        "User-Agent": "ReturnerTest/1.0",
                    },
                    allow_redirects=False,
                ) as login_resp:
                    assert login_resp.status == 302
        finally:
            await proxy_runner.cleanup()
            await upstream_runner.cleanup()

    try:
        asyncio.run(scenario())
        started = [e for e in publisher.events if e.type == EventType.SESSION_STARTED]
        assert len(started) == 1
        assert started[0].payload["tls_fingerprint"] == "ja3-demo-fp"

        ident = store.get_identity(started[0].identity_id)
        assert ident is not None
        signal_pairs = {(s.signal_kind, s.signal_value) for s in ident.signals}
        assert ("tls_fingerprint", "ja3-demo-fp") in signal_pairs
        assert ("user_agent", "ReturnerTest/1.0") in signal_pairs
    finally:
        store.close()


def test_edge_templates_match_decoy_bytes() -> None:
    """Ensure Edge pre-auth templates and static assets are byte-identical to decoy/."""
    repo_root = Path(__file__).resolve().parents[2]
    pairs = [
        ("edge/templates/login.html", "decoy/app/templates/login.html"),
        ("edge/templates/404.html", "decoy/app/templates/404.html"),
        ("edge/templates/env.tmpl", "decoy/image/.env.template"),
        ("edge/templates/robots.txt", "decoy/image/robots.txt"),
        ("edge/templates/static/style.css", "decoy/app/static/style.css"),
        ("edge/templates/static/logo.svg", "decoy/app/static/logo.svg"),
    ]
    for edge_rel, decoy_rel in pairs:
        assert (repo_root / edge_rel).read_bytes() == (
            repo_root / decoy_rel
        ).read_bytes(), f"{edge_rel} drifted from {decoy_rel}"


def test_default_web_proxy_serves_bundled_static_assets_preauth(tmp_path: Path) -> None:
    """Default WebProxyConfig serves /static/style.css and /static/logo.svg pre-auth."""
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()
    controller = SpyController()
    gate = Gate(
        policy=policy,
        auth_check=store.check_auth,
        allocator=controller.allocate,
        destroyer=controller.destroy,
        expire_identity=store.expire_identity,
    )

    async def scenario() -> None:
        proxy_runner, proxy_port = await _start_edge_web(
            gate, store, WebProxyConfig(), publisher
        )
        base = f"http://127.0.0.1:{proxy_port}"
        try:
            async with ClientSession() as client:
                async with client.get(f"{base}/static/style.css") as r:
                    assert r.status == 200
                    assert r.content_type == "text/css"
                    assert r.headers["Server"] == DEFAULT_SERVER_HEADER

                async with client.get(f"{base}/static/logo.svg") as r:
                    assert r.status == 200
                    assert r.content_type == "image/svg+xml"
                    assert r.headers["Server"] == DEFAULT_SERVER_HEADER

            assert controller.allocate_calls == []
        finally:
            await proxy_runner.cleanup()

    try:
        asyncio.run(scenario())
    finally:
        store.close()


def test_web_login_upstream_401_does_not_persist_session_or_cookie(
    tmp_path: Path,
) -> None:
    """Upstream >= 400 on POST /login must not set session cookie or leak container."""
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    publisher = AsyncInMemoryEventPublisher()

    async def reject_login(_: web.Request) -> web.Response:
        return web.Response(status=401, text="Unauthorized")

    async def scenario() -> None:
        upstream_app = web.Application()
        upstream_app.router.add_post("/login", reject_login)
        upstream_runner = web.AppRunner(upstream_app)
        await upstream_runner.setup()
        upstream_site = web.TCPSite(upstream_runner, "127.0.0.1", 0)
        await upstream_site.start()
        upstream_port = int(upstream_site._server.sockets[0].getsockname()[1])

        controller = SpyController(http_port=upstream_port)
        gate = Gate(
            policy=policy,
            auth_check=store.check_auth,
            allocator=controller.allocate,
            destroyer=controller.destroy,
            expire_identity=store.expire_identity,
        )
        proxy_runner, proxy_port = await _start_edge_web(
            gate,
            store,
            WebProxyConfig(container_http_port=upstream_port),
            publisher,
        )
        base = f"http://127.0.0.1:{proxy_port}"
        try:
            async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
                async with client.post(
                    f"{base}/login",
                    data={"username": "admin", "password": "admin123"},
                    allow_redirects=False,
                ) as login_resp:
                    assert login_resp.status == 401
                    assert SESSION_COOKIE_NAME not in login_resp.cookies

                async with client.get(
                    f"{base}/customers", allow_redirects=False
                ) as cust_resp:
                    assert cust_resp.status == 302
                    assert cust_resp.headers["Location"] == "/login"

            assert len(controller.allocate_calls) == 1
            assert len(controller.destroy_calls) == 1
            assert not any(
                e.type == EventType.SESSION_STARTED for e in publisher.events
            )
        finally:
            await proxy_runner.cleanup()
            await upstream_runner.cleanup()

    try:
        asyncio.run(scenario())
    finally:
        store.close()
