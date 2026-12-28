"""aiohttp Edge web proxy (owner: Security A).

Serves Edge-owned bait endpoints (/robots.txt, /.env, pre-auth GET /login,
pre-auth 404, pre-auth redirects) before any container exists, captures raw
POST bodies, evaluates credentials through Gate + Registry + Controller on
POST /login, and reverse-proxies authenticated sessions to the decoy container.
"""

import asyncio
import contextlib
import logging
import mimetypes
import os
import secrets
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs
from uuid import uuid4

import aiohttp
import httpx
from aiohttp import ClientSession, web

from common.events import Door, Event, EventType
from edge.brain_guard import BrainHealthConfig, BrainHealthMonitor, BrainProbeFn
from edge.events import (
    AsyncEventPublisher,
    build_async_publisher_from_env,
    safe_publish,
)
from edge.gate import (
    AllocationResult,
    Gate,
    HttpControllerAllocator,
    HttpRegistryAuthClient,
    IssueCredentialFn,
    RecordSignalsFn,
    check_gate,
)
from edge.tier0 import Tier0BehaviorTracker, extract_web_tier0
from registry.models import IssueCredentialRequest, RecordSignalsRequest
from registry.policy import load_gate_policy

logger = logging.getLogger(__name__)

DEFAULT_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
DEFAULT_STATIC_DIR = DEFAULT_TEMPLATES_DIR / "static"
VISITOR_COOKIE_NAME = "vessara_vid"
SESSION_COOKIE_NAME = "vessara_edge_sid"
DEFAULT_SERVER_HEADER = "nginx/1.22.1"
MAX_POST_BODY_BYTES = 65536
EVENT_POST_BODY_MAX_BYTES = 4096
PROTECTED_PREFIXES = ("/customers", "/orders", "/invoices", "/admin")

TERMINATE_SESSION_KEY: web.AppKey[Callable[[str, str], Awaitable[bool]]] = web.AppKey(
    "terminate_session"
)
TERMINATE_ALL_SESSIONS_KEY: web.AppKey[Callable[[str], Awaitable[int]]] = web.AppKey(
    "terminate_all_sessions"
)

_HOP_BY_HOP_REQ_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
        "accept-encoding",
    }
)
_HOP_BY_HOP_RESP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "content-encoding",
        "server",
    }
)
_EDGE_COOKIES = frozenset({VISITOR_COOKIE_NAME, SESSION_COOKIE_NAME})


@dataclass
class WebProxyConfig:
    """Runtime configuration for the Edge aiohttp web proxy."""

    host: str = "0.0.0.0"
    port: int = 8080
    templates_dir: Path = DEFAULT_TEMPLATES_DIR
    static_dir: Path | None = DEFAULT_STATIC_DIR
    container_http_port: int = 80
    server_header: str = DEFAULT_SERVER_HEADER
    upstream_timeout_s: float = 10.0
    reaper_interval_s: float = 5.0
    idle_timeout_override_s: float | None = None
    hard_cap_override_s: float | None = None
    brain_health_url: str | None = None
    brain_check_interval_s: float = 5.0
    brain_failure_threshold: int = 3


@dataclass
class _WebSession:
    session_id: str
    identity_id: str
    source_ip: str
    container: AllocationResult
    created_at: float
    last_activity: float
    idle_timeout_s: float
    hard_cap_s: float
    torn_down: bool = False


class _TemplateSet:
    """Loaded static templates for Edge-owned responses."""

    def __init__(self, templates_dir: Path) -> None:
        self.login_html = (templates_dir / "login.html").read_text(encoding="utf-8")
        self.not_found_html = (templates_dir / "404.html").read_text(encoding="utf-8")
        self.robots_txt = (templates_dir / "robots.txt").read_text(encoding="utf-8")
        self.env_template = (templates_dir / "env.tmpl").read_text(encoding="utf-8")


def _extract_source_ip(request: web.Request) -> str:
    return request.remote or "unknown"


def _is_protected_path(path: str) -> bool:
    if path == "/":
        return True
    return any(
        path == prefix or path.startswith(f"{prefix}/") for prefix in PROTECTED_PREFIXES
    )


def _strip_edge_cookies(cookie_header: str) -> str:
    kept: list[str] = []
    for part in cookie_header.split(";"):
        piece = part.strip()
        if not piece:
            continue
        name = piece.split("=", 1)[0].strip()
        if name not in _EDGE_COOKIES:
            kept.append(piece)
    return "; ".join(kept)


def _build_upstream_headers(request: web.Request, source_ip: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for key, value in request.headers.items():
        low = key.lower()
        if low in _HOP_BY_HOP_REQ_HEADERS:
            continue
        if low == "cookie":
            cleaned = _strip_edge_cookies(value)
            if cleaned:
                headers["Cookie"] = cleaned
            continue
        headers[key] = value
    prior_xff = request.headers.get("X-Forwarded-For")
    headers["X-Forwarded-For"] = f"{prior_xff}, {source_ip}" if prior_xff else source_ip
    return headers


def _truncate_post_body(raw_body: bytes) -> str:
    return raw_body[:EVENT_POST_BODY_MAX_BYTES].decode("utf-8", errors="replace")


def _parse_login_credentials(raw_body: bytes, content_type: str) -> tuple[str, str]:
    text = raw_body.decode("utf-8", errors="replace")
    if "application/json" in content_type.lower():
        try:
            import json

            parsed: Any = json.loads(text)
        except ValueError:
            return "", ""
        if isinstance(parsed, Mapping):
            return str(parsed.get("username", "")), str(parsed.get("password", ""))
        return "", ""

    form = parse_qs(text, keep_blank_values=True)
    username = form.get("username", [""])[0]
    password = form.get("password", [""])[0]
    return username, password


def _response_with_server_header(
    server_header: str,
    *,
    status: int = 200,
    text: str | None = None,
    body: bytes | None = None,
    content_type: str | None = None,
    headers: Mapping[str, str] | None = None,
) -> web.Response:
    merged: dict[str, str] = dict(headers) if headers else {}
    merged["Server"] = server_header
    return web.Response(
        status=status,
        text=text,
        body=body,
        content_type=content_type,
        headers=merged,
    )


async def _teardown_web_session(
    session: _WebSession,
    gate: Gate,
    publisher: AsyncEventPublisher | None = None,
    reason: str = "client_disconnect",
) -> None:
    if session.torn_down:
        return
    session.torn_down = True
    try:
        await asyncio.to_thread(
            gate.end_session,
            session.session_id,
            session.container.container_id,
            session.identity_id,
        )
    except (httpx.HTTPError, OSError, RuntimeError, ValueError) as exc:
        logger.warning(
            "Web teardown failed for session %s container %s: %s",
            session.session_id,
            session.container.container_id,
            exc,
        )
    duration_s = round(max(0.0, time.monotonic() - session.created_at), 3)
    await safe_publish(
        publisher,
        Event(
            session_id=session.session_id,
            identity_id=session.identity_id,
            door=Door.WEB,
            type=EventType.SESSION_ENDED,
            payload={"reason": reason, "duration_s": duration_s},
        ),
    )


def build_web_app(
    gate: Gate,
    issue_credential: IssueCredentialFn,
    config: WebProxyConfig | None = None,
    publisher: AsyncEventPublisher | None = None,
    record_signals: RecordSignalsFn | None = None,
    behavior_tracker: Tier0BehaviorTracker | None = None,
    brain_probe: BrainProbeFn | None = None,
) -> web.Application:
    """Build the Edge aiohttp web Application."""
    cfg = config or WebProxyConfig()
    templates = _TemplateSet(cfg.templates_dir)
    tracker = behavior_tracker or Tier0BehaviorTracker()
    sessions: dict[str, _WebSession] = {}
    client_holder: dict[str, ClientSession] = {}
    reaper_holder: dict[str, asyncio.Task[None]] = {}
    monitor_holder: dict[str, BrainHealthMonitor] = {}

    async def _emit_web_request(
        request: web.Request,
        *,
        status_code: int,
        source_ip: str,
        proxied: bool,
        session_id: str | None = None,
        identity_id: str | None = None,
        redirect_location: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        tier0 = extract_web_tier0(request, VISITOR_COOKIE_NAME)
        payload: dict[str, Any] = {
            "method": request.method,
            "path": request.path,
            "query": request.query_string,
            "status_code": status_code,
            "redirect_location": redirect_location,
            "user_agent": tier0.user_agent,
            "src_ip": source_ip,
            "proxied": proxied,
        }
        if tier0.tls_fingerprint is not None:
            payload["tls_fingerprint"] = tier0.tls_fingerprint
        if extra:
            payload.update(extra)
        await safe_publish(
            publisher,
            Event(
                session_id=session_id,
                identity_id=identity_id,
                door=Door.WEB,
                type=EventType.WEB_REQUEST,
                payload=payload,
            ),
        )

    async def _reap_loop() -> None:
        while True:
            await asyncio.sleep(cfg.reaper_interval_s)
            now = time.monotonic()
            expired: list[tuple[_WebSession, str]] = []
            for sid, sess in list(sessions.items()):
                if now - sess.created_at >= sess.hard_cap_s:
                    sessions.pop(sid, None)
                    expired.append((sess, "hard_cap"))
                elif now - sess.last_activity >= sess.idle_timeout_s:
                    sessions.pop(sid, None)
                    expired.append((sess, "idle_timeout"))
            for sess, end_reason in expired:
                await _teardown_web_session(
                    sess, gate, publisher=publisher, reason=end_reason
                )

    async def terminate_session(session_id: str, reason: str = "brain_error") -> bool:
        sess = sessions.pop(session_id, None)
        if sess is None:
            return False
        await _teardown_web_session(sess, gate, publisher=publisher, reason=reason)
        return True

    async def terminate_all_sessions(reason: str = "brain_error") -> int:
        active = [sessions.pop(sid) for sid in list(sessions.keys())]
        for sess in active:
            await _teardown_web_session(sess, gate, publisher=publisher, reason=reason)
        return len(active)

    async def on_startup(_: web.Application) -> None:
        client_holder["client"] = ClientSession(
            timeout=aiohttp.ClientTimeout(total=cfg.upstream_timeout_s),
            cookie_jar=aiohttp.DummyCookieJar(),
        )
        reaper_holder["task"] = asyncio.create_task(_reap_loop())
        monitor = BrainHealthMonitor(
            config=BrainHealthConfig(
                health_url=cfg.brain_health_url,
                check_interval_s=cfg.brain_check_interval_s,
                failure_threshold=cfg.brain_failure_threshold,
            ),
            on_failure=lambda: terminate_all_sessions(reason="brain_error"),
            probe=brain_probe,
        )
        if monitor.enabled:
            monitor_holder["monitor"] = monitor
            monitor.start()

    async def on_cleanup(_: web.Application) -> None:
        monitor = monitor_holder.pop("monitor", None)
        if monitor is not None:
            await monitor.stop()
        task = reaper_holder.pop("task", None)
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        await terminate_all_sessions(reason="client_disconnect")
        client = client_holder.pop("client", None)
        if client is not None:
            await client.close()

    def _get_active_session(request: web.Request) -> _WebSession | None:
        sid = request.cookies.get(SESSION_COOKIE_NAME)
        if not sid:
            return None
        sess = sessions.get(sid)
        if sess is None or sess.torn_down:
            return None
        now = time.monotonic()
        if now - sess.created_at >= sess.hard_cap_s:
            sessions.pop(sid, None)
            asyncio.create_task(
                _teardown_web_session(
                    sess, gate, publisher=publisher, reason="hard_cap"
                )
            )
            return None
        if now - sess.last_activity >= sess.idle_timeout_s:
            sessions.pop(sid, None)
            asyncio.create_task(
                _teardown_web_session(
                    sess, gate, publisher=publisher, reason="idle_timeout"
                )
            )
            return None
        sess.last_activity = now
        return sess

    async def _forward_to_container(
        request: web.Request,
        session: _WebSession,
        raw_body: bytes | None,
        source_ip: str,
    ) -> web.Response:
        client = client_holder["client"]
        url = (
            f"http://{session.container.ip}:{cfg.container_http_port}{request.raw_path}"
        )
        fwd_headers = _build_upstream_headers(request, source_ip)
        async with client.request(
            request.method,
            url,
            headers=fwd_headers,
            data=raw_body,
            allow_redirects=False,
        ) as upstream_resp:
            resp_body = await upstream_resp.read()
            resp_headers: list[tuple[str, str]] = []
            for key, value in upstream_resp.headers.items():
                if key.lower() in _HOP_BY_HOP_RESP_HEADERS:
                    continue
                resp_headers.append((key, value))
            resp_headers.append(("Server", cfg.server_header))
            return web.Response(
                status=upstream_resp.status,
                body=resp_body,
                headers=resp_headers,
            )

    async def _handle_robots(request: web.Request, source_ip: str) -> web.Response:
        sess = _get_active_session(request)
        resp = _response_with_server_header(
            cfg.server_header,
            status=200,
            text=templates.robots_txt,
            content_type="text/plain",
        )
        await _emit_web_request(
            request,
            status_code=200,
            source_ip=source_ip,
            proxied=False,
            session_id=sess.session_id if sess else None,
            identity_id=sess.identity_id if sess else None,
        )
        return resp

    async def _handle_env(request: web.Request, source_ip: str) -> web.Response:
        sess = _get_active_session(request)
        existing_cookie = request.cookies.get(VISITOR_COOKIE_NAME)
        visitor_key = existing_cookie or secrets.token_urlsafe(18)

        try:
            issued = await asyncio.to_thread(
                issue_credential,
                IssueCredentialRequest(visitor_key=visitor_key, source_ip=source_ip),
            )
        except (httpx.HTTPError, OSError, RuntimeError, ValueError) as exc:
            logger.warning("Registry credential issuance failed: %s", exc)
            resp = _response_with_server_header(
                cfg.server_header,
                status=503,
                text="Service temporarily unavailable\n",
                content_type="text/plain",
            )
            await _emit_web_request(
                request,
                status_code=503,
                source_ip=source_ip,
                proxied=False,
                session_id=sess.session_id if sess else None,
                identity_id=sess.identity_id if sess else None,
            )
            return resp

        body_text = templates.env_template.format(
            username=issued.username,
            password=issued.password,
        )
        if record_signals is not None:
            tier0 = extract_web_tier0(request, VISITOR_COOKIE_NAME)
            try:
                await asyncio.to_thread(
                    record_signals,
                    issued.identity_id,
                    RecordSignalsRequest(
                        door="web",
                        source_ip=source_ip,
                        visitor_key=visitor_key,
                        tls_fingerprint=tier0.tls_fingerprint,
                        user_agent=tier0.user_agent,
                    ),
                )
            except (httpx.HTTPError, OSError, RuntimeError, ValueError) as exc:
                logger.warning("Failed to record Tier 0 signals on /.env: %s", exc)
        resp = _response_with_server_header(
            cfg.server_header,
            status=200,
            text=body_text,
            content_type="text/plain",
        )
        if existing_cookie is None:
            resp.set_cookie(
                VISITOR_COOKIE_NAME,
                visitor_key,
                httponly=True,
                samesite="Lax",
                path="/",
            )
        await _emit_web_request(
            request,
            status_code=200,
            source_ip=source_ip,
            proxied=False,
            session_id=sess.session_id if sess else None,
            identity_id=issued.identity_id,
        )
        return resp

    async def _handle_login_post(request: web.Request, source_ip: str) -> web.Response:
        raw_body = await request.content.read(MAX_POST_BODY_BYTES)
        existing_session = _get_active_session(request)

        await safe_publish(
            publisher,
            Event(
                session_id=existing_session.session_id if existing_session else None,
                identity_id=existing_session.identity_id if existing_session else None,
                door=Door.WEB,
                type=EventType.WEB_POST_BODY,
                payload={
                    "method": "POST",
                    "path": request.path,
                    "src_ip": source_ip,
                    "content_type": request.content_type,
                    "body": _truncate_post_body(raw_body),
                },
            ),
        )

        new_session = False
        gate_reason = "existing_session"
        session = existing_session
        if session is None:
            username, password = _parse_login_credentials(
                raw_body, request.content_type
            )
            tier0 = extract_web_tier0(request, VISITOR_COOKIE_NAME)
            visitor_key = tier0.visitor_cookie
            timing = tracker.record_credential_attempt(
                source_ip, "web", username, password
            )
            timing_bucket = "rapid_spray" if timing.likely_bot else "interactive"
            decision = await asyncio.to_thread(
                check_gate,
                gate,
                username,
                password,
                "web",
                source_ip,
                visitor_key,
                None,
                None,
                tier0.tls_fingerprint,
                tier0.user_agent,
                timing_bucket,
            )
            allowed = bool(
                decision.allowed
                and decision.container is not None
                and decision.identity_id is not None
            )
            gate_reason = (
                "no_container"
                if (decision.allowed and not allowed)
                else decision.reason
            )
            sid = str(uuid4()) if allowed else None

            await safe_publish(
                publisher,
                Event(
                    session_id=sid,
                    identity_id=decision.identity_id,
                    door=Door.WEB,
                    type=EventType.GATE_DECISION,
                    payload={
                        "decision": "allow" if allowed else "deny",
                        "reason": gate_reason,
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
                        door=Door.WEB,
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
                        door=Door.WEB,
                        type=EventType.CAPACITY_DENIED,
                        payload={
                            "src_ip": source_ip,
                            "username": username,
                            "reason": gate_reason,
                            "error_code": decision.error_code or gate_reason,
                        },
                    ),
                )

            if (
                not allowed
                or sid is None
                or decision.container is None
                or decision.identity_id is None
            ):
                resp = _response_with_server_header(
                    cfg.server_header,
                    status=401,
                    text=templates.login_html,
                    content_type="text/html",
                )
                await _emit_web_request(
                    request,
                    status_code=401,
                    source_ip=source_ip,
                    proxied=False,
                    identity_id=decision.identity_id,
                    extra={"gate_allowed": False, "gate_reason": gate_reason},
                )
                return resp

            now = time.monotonic()
            idle_s = float(
                cfg.idle_timeout_override_s
                if cfg.idle_timeout_override_s is not None
                else (decision.idle_timeout_s or 900)
            )
            hard_s = float(
                cfg.hard_cap_override_s
                if cfg.hard_cap_override_s is not None
                else (decision.hard_cap_s or 1800)
            )
            session = _WebSession(
                session_id=sid,
                identity_id=decision.identity_id,
                source_ip=source_ip,
                container=decision.container,
                created_at=now,
                last_activity=now,
                idle_timeout_s=idle_s,
                hard_cap_s=hard_s,
            )
            new_session = True

        try:
            resp = await _forward_to_container(request, session, raw_body, source_ip)
        except (aiohttp.ClientError, OSError, TimeoutError) as exc:
            logger.warning(
                "Upstream HTTP login forward failed for container %s: %s",
                session.container.container_id,
                exc,
            )
            if new_session and not session.container.reused:
                try:
                    await asyncio.to_thread(
                        gate.end_session,
                        session.session_id,
                        session.container.container_id,
                        session.identity_id,
                    )
                except (
                    httpx.HTTPError,
                    OSError,
                    RuntimeError,
                    ValueError,
                ) as cleanup_exc:
                    logger.warning(
                        "Failed to clean up container %s after login forward error: %s",
                        session.container.container_id,
                        cleanup_exc,
                    )
            resp = _response_with_server_header(
                cfg.server_header,
                status=502,
                text="Bad Gateway\n",
                content_type="text/plain",
            )
            await _emit_web_request(
                request,
                status_code=502,
                source_ip=source_ip,
                proxied=False,
                session_id=None if new_session else session.session_id,
                identity_id=session.identity_id,
                extra={"gate_allowed": True, "gate_reason": gate_reason},
            )
            return resp

        if new_session and resp.status >= 400:
            if not session.container.reused:
                try:
                    await asyncio.to_thread(
                        gate.end_session,
                        session.session_id,
                        session.container.container_id,
                        session.identity_id,
                    )
                except (
                    httpx.HTTPError,
                    OSError,
                    RuntimeError,
                    ValueError,
                ) as cleanup_exc:
                    logger.warning(
                        "Failed to clean up container %s after rejected login (%s): %s",
                        session.container.container_id,
                        resp.status,
                        cleanup_exc,
                    )
            await _emit_web_request(
                request,
                status_code=resp.status,
                source_ip=source_ip,
                proxied=True,
                session_id=None,
                identity_id=session.identity_id,
                redirect_location=resp.headers.get("Location"),
                extra={"gate_allowed": True, "gate_reason": gate_reason},
            )
            return resp

        if new_session:
            gate.register_session(
                session.session_id,
                source_ip,
                session.identity_id,
                session.container.container_id,
            )
            sessions[session.session_id] = session
            await safe_publish(
                publisher,
                Event(
                    session_id=session.session_id,
                    identity_id=session.identity_id,
                    door=Door.WEB,
                    type=EventType.SESSION_STARTED,
                    payload={
                        "src_ip": source_ip,
                        "username": username,
                        "credential_kind": decision.kind,
                        "container_id": session.container.container_id,
                        "tls_fingerprint": tier0.tls_fingerprint,
                        "is_returner": decision.is_returner,
                        "likely_bot": timing.likely_bot,
                    },
                ),
            )
            resp.set_cookie(
                SESSION_COOKIE_NAME,
                session.session_id,
                httponly=True,
                samesite="Lax",
                path="/",
            )
        await _emit_web_request(
            request,
            status_code=resp.status,
            source_ip=source_ip,
            proxied=True,
            session_id=session.session_id,
            identity_id=session.identity_id,
            redirect_location=resp.headers.get("Location"),
            extra={"gate_allowed": True, "gate_reason": gate_reason},
        )
        return resp

    async def _handle_authenticated(
        request: web.Request, session: _WebSession, source_ip: str
    ) -> web.Response:
        raw_body: bytes | None = None
        if request.method in {"POST", "PUT", "PATCH"}:
            raw_body = await request.content.read(MAX_POST_BODY_BYTES)
            await safe_publish(
                publisher,
                Event(
                    session_id=session.session_id,
                    identity_id=session.identity_id,
                    door=Door.WEB,
                    type=EventType.WEB_POST_BODY,
                    payload={
                        "method": request.method,
                        "path": request.path,
                        "src_ip": source_ip,
                        "content_type": request.content_type,
                        "body": _truncate_post_body(raw_body),
                    },
                ),
            )

        try:
            resp = await _forward_to_container(request, session, raw_body, source_ip)
        except (aiohttp.ClientError, OSError, TimeoutError) as exc:
            logger.warning(
                "Upstream HTTP request failed for container %s: %s",
                session.container.container_id,
                exc,
            )
            resp = _response_with_server_header(
                cfg.server_header,
                status=502,
                text="Bad Gateway\n",
                content_type="text/plain",
            )
            await _emit_web_request(
                request,
                status_code=502,
                source_ip=source_ip,
                proxied=False,
                session_id=session.session_id,
                identity_id=session.identity_id,
            )
            return resp

        if request.path == "/logout":
            resp.del_cookie(SESSION_COOKIE_NAME, path="/")
            sessions.pop(session.session_id, None)
            await _teardown_web_session(
                session, gate, publisher=publisher, reason="client_disconnect"
            )

        await _emit_web_request(
            request,
            status_code=resp.status,
            source_ip=source_ip,
            proxied=True,
            session_id=session.session_id,
            identity_id=session.identity_id,
            redirect_location=resp.headers.get("Location"),
        )
        return resp

    async def _handle_preauth_static(
        request: web.Request, source_ip: str
    ) -> web.Response | None:
        if not request.path.startswith("/static/") or cfg.static_dir is None:
            return None
        rel = request.path.removeprefix("/static/")
        if not rel:
            return None
        base = cfg.static_dir.resolve()
        candidate = (base / rel).resolve()
        if not candidate.is_relative_to(base) or not candidate.is_file():
            return None
        ctype, _ = mimetypes.guess_type(str(candidate))
        resp = _response_with_server_header(
            cfg.server_header,
            status=200,
            body=candidate.read_bytes(),
            content_type=ctype or "application/octet-stream",
        )
        await _emit_web_request(
            request, status_code=200, source_ip=source_ip, proxied=False
        )
        return resp

    async def handle_all(request: web.Request) -> web.Response:
        source_ip = _extract_source_ip(request)
        path = request.path

        # Edge-owned bait routes (never forwarded, even after login).
        if request.method in {"GET", "HEAD"} and path == "/robots.txt":
            return await _handle_robots(request, source_ip)
        if request.method in {"GET", "HEAD"} and path == "/.env":
            return await _handle_env(request, source_ip)

        if request.method == "POST" and path == "/login":
            return await _handle_login_post(request, source_ip)

        session = _get_active_session(request)
        if session is not None:
            return await _handle_authenticated(request, session, source_ip)

        # Unauthenticated routes (allocate nothing).
        if request.method in {"GET", "HEAD"} and path == "/login":
            resp = _response_with_server_header(
                cfg.server_header,
                status=200,
                text=templates.login_html,
                content_type="text/html",
            )
            await _emit_web_request(
                request, status_code=200, source_ip=source_ip, proxied=False
            )
            return resp

        if request.method in {"GET", "HEAD"}:
            static_resp = await _handle_preauth_static(request, source_ip)
            if static_resp is not None:
                return static_resp

        if path == "/logout" or _is_protected_path(path):
            resp = _response_with_server_header(
                cfg.server_header,
                status=302,
                text="",
                content_type="text/plain",
                headers={"Location": "/login"},
            )
            await _emit_web_request(
                request,
                status_code=302,
                source_ip=source_ip,
                proxied=False,
                redirect_location="/login",
            )
            return resp

        resp = _response_with_server_header(
            cfg.server_header,
            status=404,
            text=templates.not_found_html,
            content_type="text/html",
        )
        await _emit_web_request(
            request, status_code=404, source_ip=source_ip, proxied=False
        )
        return resp

    app = web.Application()
    app[TERMINATE_SESSION_KEY] = terminate_session
    app[TERMINATE_ALL_SESSIONS_KEY] = terminate_all_sessions
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    app.router.add_route("*", "/{tail:.*}", handle_all)
    return app


def main() -> None:
    """CLI entrypoint to run the Edge aiohttp web proxy."""
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    policy = load_gate_policy()
    auth_client = HttpRegistryAuthClient(
        os.getenv("REGISTRY_URL", "http://127.0.0.1:8001")
    )
    allocator = HttpControllerAllocator(
        os.getenv("CONTROLLER_URL", "http://127.0.0.1:8000")
    )
    gate = Gate(
        policy=policy,
        auth_check=auth_client,
        allocator=allocator,
        destroyer=allocator.destroy,
        expire_identity=auth_client.expire_identity,
    )
    static_env = os.getenv("WEB_STATIC_DIR")
    config = WebProxyConfig(
        host=os.getenv("WEB_PROXY_HOST", "0.0.0.0"),
        port=int(os.getenv("WEB_PROXY_PORT", "8080")),
        templates_dir=Path(os.getenv("WEB_TEMPLATES_DIR", str(DEFAULT_TEMPLATES_DIR))),
        static_dir=Path(static_env) if static_env else DEFAULT_STATIC_DIR,
        container_http_port=int(os.getenv("CONTAINER_HTTP_PORT", "80")),
        server_header=os.getenv("WEB_SERVER_HEADER", DEFAULT_SERVER_HEADER),
        brain_health_url=os.getenv("BRAIN_HEALTH_URL"),
    )
    publisher = build_async_publisher_from_env()
    app = build_web_app(
        gate=gate,
        issue_credential=auth_client.issue_credential,
        config=config,
        publisher=publisher,
        record_signals=auth_client.record_signals,
    )
    try:
        web.run_app(app, host=config.host, port=config.port)
    finally:
        auth_client.close()
        allocator.close()


if __name__ == "__main__":
    main()
