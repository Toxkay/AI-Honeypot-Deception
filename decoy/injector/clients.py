"""Concrete HTTP and Redis transport clients for ``decoy/injector/``.

Keeps ``decoy/`` strictly decoupled from ``brain/``, ``controller/``, and
``common/`` while speaking their exact HTTP and Redis Streams contracts:
- Brain HTTP API (``POST /generate-artifact``, ``GET /health`` on port 8100)
- Controller HTTP API (``POST /containers/{container_id}/inject``, ``GET /containers``)
- Redis Streams ``events`` publisher (``Event`` v1.0 8-field envelope)
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Self
from urllib.parse import quote

import httpx

from decoy.injector.adapters import build_controller_inject_payload
from decoy.injector.models import FileArtifactProposal, InjectFileResult

BRAIN_ALLOWED_LOGIN_USERS: frozenset[str] = frozenset({"deploy", "admin", "backup"})

EVENT_ENVELOPE_KEYS: frozenset[str] = frozenset(
    {
        "event_id",
        "ts",
        "session_id",
        "identity_id",
        "door",
        "type",
        "payload",
        "schema_version",
    }
)

_CONTROLLER_DEFAULT_ERROR_CODES: dict[int, str] = {
    404: "not_found",
    409: "path_exists",
    422: "path_invalid",
    502: "inject_failed",
    503: "backend_unavailable",
}


class BrainClientError(RuntimeError):
    """Typed error raised when Brain HTTP calls fail or return invalid payloads."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.retryable = retryable


@dataclass(frozen=True)
class BrainArtifactResult:
    """Parsed response from Brain's ``POST /generate-artifact``."""

    status: str
    artifact: dict[str, Any] | None
    used_fallback: bool
    source: str
    error: str | None = None


class BrainArtifactClient:
    """Synchronous HTTP client for Brain's ``POST /generate-artifact`` and ``GET /health``."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8100",
        timeout_s: float = 35.0,
        *,
        client: httpx.Client | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout_s = float(timeout_s)
        self._owns_client = client is None
        self._client = (
            client
            if client is not None
            else httpx.Client(base_url=self._base_url, timeout=self._timeout_s)
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def health(self) -> bool:
        """Return ``True`` when Brain ``GET /health`` responds ``200`` with ``status == 'ok'``."""
        try:
            resp = self._client.get(f"{self._base_url}/health")
        except httpx.HTTPError:
            return False
        if resp.status_code != 200:
            return False
        try:
            body = resp.json()
        except ValueError:
            return False
        return isinstance(body, Mapping) and body.get("status") == "ok"

    def generate_artifact(
        self,
        *,
        profile: Mapping[str, Any],
        proposal: Mapping[str, Any],
        session_id: str | None = None,
        identity_id: str | None = None,
        login_user: str = "deploy",
        universe_slice: Mapping[str, Any] | None = None,
        world_state_slice: Mapping[str, Any] | None = None,
        attacker_data: Any = None,
        honeytoken_kind: str | None = None,
    ) -> BrainArtifactResult:
        """Request a tailored decoy artifact from Brain's ``POST /generate-artifact``."""
        if login_user not in BRAIN_ALLOWED_LOGIN_USERS:
            raise ValueError(
                "login_user must be one of "
                f"{sorted(BRAIN_ALLOWED_LOGIN_USERS)}, got {login_user!r}"
            )

        payload: dict[str, Any] = {
            "session_id": session_id,
            "identity_id": identity_id,
            "login_user": login_user,
            "profile": dict(profile),
            "proposal": dict(proposal),
            "universe_slice": (
                dict(universe_slice) if universe_slice is not None else {}
            ),
            "world_state_slice": (
                dict(world_state_slice) if world_state_slice is not None else {}
            ),
            "attacker_data": attacker_data,
            "honeytoken_kind": honeytoken_kind,
        }

        try:
            resp = self._client.post(
                f"{self._base_url}/generate-artifact",
                json=payload,
            )
        except httpx.TimeoutException as exc:
            raise BrainClientError(
                f"Brain /generate-artifact timed out: {exc}",
                status_code=None,
                retryable=True,
            ) from exc
        except httpx.HTTPError as exc:
            raise BrainClientError(
                f"Brain /generate-artifact network error: {exc}",
                status_code=None,
                retryable=True,
            ) from exc

        if resp.status_code != 200:
            detail = _extract_http_error_detail(resp)
            retryable = resp.status_code >= 500 or resp.status_code in (408, 429)
            raise BrainClientError(
                f"Brain /generate-artifact returned HTTP {resp.status_code}: {detail}",
                status_code=resp.status_code,
                retryable=retryable,
            )

        try:
            body = resp.json()
        except ValueError as exc:
            raise BrainClientError(
                "Brain /generate-artifact returned invalid JSON",
                status_code=200,
                retryable=True,
            ) from exc

        if not isinstance(body, Mapping):
            raise BrainClientError(
                "Brain /generate-artifact response must be a JSON object",
                status_code=200,
                retryable=True,
            )

        status = body.get("status")
        if status not in ("ok", "skipped"):
            raise BrainClientError(
                f"Brain /generate-artifact returned unexpected status: {status!r}",
                status_code=200,
                retryable=False,
            )

        raw_artifact = body.get("artifact")
        if status == "ok":
            if not isinstance(raw_artifact, Mapping):
                raise BrainClientError(
                    "Brain /generate-artifact returned status='ok' without artifact object",
                    status_code=200,
                    retryable=False,
                )
            artifact: dict[str, Any] | None = dict(raw_artifact)
        else:
            if raw_artifact is not None and not isinstance(raw_artifact, Mapping):
                raise BrainClientError(
                    "Brain /generate-artifact artifact field must be an object or null",
                    status_code=200,
                    retryable=False,
                )
            artifact = dict(raw_artifact) if raw_artifact is not None else None

        raw_error = body.get("error")
        return BrainArtifactResult(
            status=status,
            artifact=artifact,
            used_fallback=bool(body.get("used_fallback", False)),
            source=str(body.get("source", "")),
            error=str(raw_error) if raw_error is not None else None,
        )


class ControllerInjectError(RuntimeError):
    """Typed error raised when Controller HTTP calls fail."""

    def __init__(
        self,
        *,
        code: str,
        message: str,
        status_code: int | None = None,
        retryable: bool = False,
    ) -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.retryable = retryable


class HttpControllerInjectorClient:
    """Concrete ``FileInjectorClient`` calling Security B's Controller HTTP API."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        timeout_s: float = 10.0,
        *,
        client: httpx.Client | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout_s = float(timeout_s)
        self._owns_client = client is None
        self._client = (
            client
            if client is not None
            else httpx.Client(base_url=self._base_url, timeout=self._timeout_s)
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def inject_file(
        self, container_id: str, proposal: FileArtifactProposal
    ) -> InjectFileResult:
        """Inject one file via ``POST /containers/{container_id}/inject``."""
        if not isinstance(container_id, str) or not container_id.strip():
            raise ValueError("container_id must be a non-empty string")

        encoded_id = quote(container_id, safe="")
        payload = build_controller_inject_payload(proposal)
        try:
            resp = self._client.post(
                f"{self._base_url}/containers/{encoded_id}/inject",
                json=payload,
            )
        except httpx.HTTPError as exc:
            raise ControllerInjectError(
                code="backend_unavailable",
                message=f"Controller inject request failed: {exc}",
                status_code=None,
                retryable=True,
            ) from exc

        if resp.status_code < 200 or resp.status_code >= 300:
            raise _parse_controller_error(resp)

        try:
            body = resp.json()
        except ValueError as exc:
            raise ControllerInjectError(
                code="inject_failed",
                message="Controller returned invalid JSON response",
                status_code=resp.status_code,
                retryable=True,
            ) from exc

        if not isinstance(body, Mapping) or "ok" not in body or "path" not in body:
            raise ControllerInjectError(
                code="inject_failed",
                message="Controller inject response missing required keys ('ok', 'path')",
                status_code=resp.status_code,
                retryable=True,
            )

        raw_mtime_set = body.get("mtime_set")
        mtime_set = bool(raw_mtime_set) if raw_mtime_set is not None else None
        return InjectFileResult(
            ok=bool(body["ok"]),
            path=str(body["path"]),
            mtime_set=mtime_set,
        )

    def find_container_for_identity(self, identity_id: str) -> dict[str, Any] | None:
        """Query ``GET /containers`` and return the best matching container summary.

        Prefers ``state == 'running'`` when multiple entries exist for ``identity_id``,
        breaking ties by newest ``created_at`` timestamp.
        """
        if not isinstance(identity_id, str) or not identity_id:
            return None

        try:
            resp = self._client.get(f"{self._base_url}/containers")
        except httpx.HTTPError as exc:
            raise ControllerInjectError(
                code="backend_unavailable",
                message=f"Controller list_containers request failed: {exc}",
                status_code=None,
                retryable=True,
            ) from exc

        if resp.status_code < 200 or resp.status_code >= 300:
            raise _parse_controller_error(resp)

        try:
            body = resp.json()
        except ValueError as exc:
            raise ControllerInjectError(
                code="list_failed",
                message="Controller /containers returned invalid JSON",
                status_code=resp.status_code,
                retryable=True,
            ) from exc

        if not isinstance(body, Mapping) or not isinstance(
            body.get("containers"), list
        ):
            raise ControllerInjectError(
                code="list_failed",
                message="Controller /containers response missing 'containers' list",
                status_code=resp.status_code,
                retryable=True,
            )

        matches = [
            dict(item)
            for item in body["containers"]
            if isinstance(item, Mapping) and item.get("identity_id") == identity_id
        ]
        if not matches:
            return None

        matches.sort(
            key=lambda item: (
                1 if item.get("state") == "running" else 0,
                str(item.get("created_at") or ""),
            ),
            reverse=True,
        )
        return matches[0]


class RedisEventPublisher:
    """Concrete ``EventPublisher`` writing v1.0 events to the Redis ``events`` stream."""

    def __init__(
        self,
        redis_client: Any,
        *,
        stream: str = "events",
        owns_client: bool = False,
    ) -> None:
        if not isinstance(stream, str) or not stream:
            raise ValueError("stream must be a non-empty string")
        self._redis = redis_client
        self._stream = stream
        self._owns_client = owns_client

    @classmethod
    def from_url(
        cls,
        redis_url: str,
        *,
        stream: str = "events",
        socket_connect_timeout: float = 5.0,
        socket_timeout: float = 5.0,
    ) -> Self:
        import redis

        client = redis.Redis.from_url(
            redis_url,
            decode_responses=True,
            socket_connect_timeout=socket_connect_timeout,
            socket_timeout=socket_timeout,
        )
        return cls(client, stream=stream, owns_client=True)

    def close(self) -> None:
        if self._owns_client and hasattr(self._redis, "close"):
            self._redis.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def publish_event(self, event: Mapping[str, Any]) -> None:
        """Validate the 8-key ``Event`` v1.0 envelope and XADD compact JSON under ``data``."""
        if not isinstance(event, Mapping):
            raise TypeError("event must be a mapping")
        keys = set(event.keys())
        if keys != EVENT_ENVELOPE_KEYS:
            missing = sorted(EVENT_ENVELOPE_KEYS - keys)
            extra = sorted(keys - EVENT_ENVELOPE_KEYS)
            parts: list[str] = []
            if missing:
                parts.append(f"missing={missing}")
            if extra:
                parts.append(f"extra={extra}")
            raise ValueError(
                f"event must contain exact Event v1.0 envelope keys ({', '.join(parts)})"
            )
        if not isinstance(event["payload"], Mapping):
            raise TypeError("event['payload'] must be a JSON object")

        payload_json = json.dumps(
            dict(event),
            separators=(",", ":"),
            ensure_ascii=False,
        )
        self._redis.xadd(self._stream, {"data": payload_json})


def _extract_http_error_detail(resp: httpx.Response) -> str:
    try:
        body = resp.json()
    except ValueError:
        return (resp.text or resp.reason_phrase or "error").strip()[:300]
    if isinstance(body, Mapping):
        if "detail" in body:
            return str(body["detail"])[:300]
        if isinstance(body.get("error"), Mapping) and "message" in body["error"]:
            return str(body["error"]["message"])[:300]
    return str(body)[:300]


def _parse_controller_error(resp: httpx.Response) -> ControllerInjectError:
    default_code = _CONTROLLER_DEFAULT_ERROR_CODES.get(
        resp.status_code, f"http_{resp.status_code}"
    )
    default_retryable = resp.status_code >= 500 or resp.status_code in (408, 429)
    try:
        body = resp.json()
    except ValueError:
        body = None

    if isinstance(body, Mapping) and isinstance(body.get("error"), Mapping):
        err = body["error"]
        code = str(err.get("code") or default_code)
        message = str(err.get("message") or resp.reason_phrase or code)
        retryable = bool(err.get("retryable", default_retryable))
        return ControllerInjectError(
            code=code,
            message=message,
            status_code=resp.status_code,
            retryable=retryable,
        )

    message = (resp.text or resp.reason_phrase or default_code).strip()[:300]
    return ControllerInjectError(
        code=default_code,
        message=message,
        status_code=resp.status_code,
        retryable=default_retryable,
    )
