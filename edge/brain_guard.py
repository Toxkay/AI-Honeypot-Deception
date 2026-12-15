"""Brain health monitor for Edge proxies (owner: Security A).

Monitors an optional Brain health endpoint (or custom async probe). When
consecutive failures reach `failure_threshold`, triggers session termination
so proxies close active sessions cleanly with `reason="brain_error"`.
"""

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import httpx

logger = logging.getLogger(__name__)

BrainProbeFn = Callable[[], Awaitable[bool]]


@dataclass
class BrainHealthConfig:
    """Configuration for optional Brain health checks."""

    health_url: str | None = None
    check_interval_s: float = 5.0
    timeout_s: float = 2.0
    failure_threshold: int = 3


class BrainHealthMonitor:
    """Background monitor invoking `on_failure` after repeated Brain probe failures."""

    def __init__(
        self,
        config: BrainHealthConfig,
        on_failure: Callable[[], Awaitable[None]],
        probe: BrainProbeFn | None = None,
    ) -> None:
        self._config = config
        self._on_failure = on_failure
        self._probe = probe
        self._client: httpx.AsyncClient | None = None
        self._task: asyncio.Task[None] | None = None
        self._consecutive_failures = 0

    @property
    def enabled(self) -> bool:
        """Return True if a custom probe or health_url is configured."""
        return self._probe is not None or bool(self._config.health_url)

    async def _check_once(self) -> bool:
        if self._probe is not None:
            try:
                return bool(await self._probe())
            except (
                httpx.HTTPError,
                OSError,
                RuntimeError,
                ValueError,
                TimeoutError,
            ) as exc:
                logger.warning("Brain probe callback failed: %s", exc)
                return False

        if not self._config.health_url:
            return True

        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self._config.timeout_s)
        try:
            resp = await self._client.get(self._config.health_url)
        except (httpx.HTTPError, OSError, TimeoutError):
            return False
        return resp.status_code == 200

    async def _loop(self) -> None:
        threshold = max(1, self._config.failure_threshold)
        while True:
            await asyncio.sleep(self._config.check_interval_s)
            healthy = await self._check_once()
            if healthy:
                self._consecutive_failures = 0
                continue
            self._consecutive_failures += 1
            if self._consecutive_failures >= threshold:
                logger.warning(
                    "Brain health check failed %d consecutive times; triggering brain_error teardown",
                    self._consecutive_failures,
                )
                self._consecutive_failures = 0
                try:
                    await self._on_failure()
                except (
                    httpx.HTTPError,
                    OSError,
                    RuntimeError,
                    ValueError,
                    TimeoutError,
                ) as exc:
                    logger.warning("Brain failure handler raised an error: %s", exc)

    def start(self) -> None:
        """Start the background monitor loop if enabled."""
        if not self.enabled or self._task is not None:
            return
        self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        """Cancel the background monitor loop and close any owned HTTP client."""
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
        if self._client is not None:
            await self._client.aclose()
            self._client = None
