import pytest

from app.backends.docker_backend import DockerBackend

from .fakes import FakeClient


@pytest.fixture(params=["fake", "docker"])
def backend(request, tmp_path):
    """The same contract tests run against a fake Docker and against real Docker.

    The "docker" variant is skipped when no Docker daemon is reachable.
    """
    if request.param == "fake":
        yield DockerBackend(
            client=FakeClient(str(tmp_path)), evidence_dir=str(tmp_path / "evidence")
        )
        return
    try:
        import docker

        client = docker.from_env()
        client.ping()
    except Exception as exc:  # noqa: BLE001 - no daemon, no permission, not installed
        pytest.skip(f"Docker is not available: {exc}")
    b = DockerBackend(client=client, evidence_dir=str(tmp_path / "evidence"))
    yield b
    # safety net: remove anything a failing test left behind
    for c in client.containers.list(all=True, filters={"label": "honey.managed=true"}):
        if c.labels.get("honey.identity_id", "").startswith("pytest-"):
            c.remove(force=True)
