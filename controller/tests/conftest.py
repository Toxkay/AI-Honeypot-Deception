import os

import pytest

from app.backends.docker_backend import DockerBackend

from .fakes import FakeClient


@pytest.fixture(params=["fake", "docker", "incus"])
def backend(request, tmp_path):
    """The same contract tests run against fake Docker, real Docker and real Incus.

    "docker" is skipped without a daemon. "incus" creates and deletes real
    containers, so it only runs with RUN_INCUS_TESTS=1 (stop the controller first).
    """
    if request.param == "fake":
        yield DockerBackend(
            client=FakeClient(str(tmp_path)), evidence_dir=str(tmp_path / "evidence")
        )
        return
    if request.param == "incus":
        yield from _incus_backend(tmp_path)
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


def _incus_backend(tmp_path):
    if os.getenv("RUN_INCUS_TESTS") != "1":
        pytest.skip("set RUN_INCUS_TESTS=1 on the Incus host")
    from app.backends import incus_backend as ib

    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("POOL_SIZE", "0")  # build on demand, no leftover warm pool
        mp.setenv("MAX_CONTAINERS", "2")
        b = ib.IncusBackend(evidence_dir=str(tmp_path / "evidence"))
        try:
            yield b
        finally:
            b.close()
            for r in ib._list_decoys():
                if r["config"].get(ib.IDENTITY_KEY, "").startswith("pytest-"):
                    ib._delete(r["name"])
