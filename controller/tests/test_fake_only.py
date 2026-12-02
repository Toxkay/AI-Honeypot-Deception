"""Failure paths that are hard to trigger in real Docker, so they use the fake."""

import pytest

from app.backends.docker_backend import DockerBackend
from app.errors import BackendError

from .fakes import FakeClient
from .test_contract import inject_req


@pytest.fixture
def fake(tmp_path):
    client = FakeClient(str(tmp_path))
    return DockerBackend(client=client, evidence_dir=str(tmp_path / "evidence")), client


def test_failed_destroy_does_not_leave_the_container_stuck(fake):
    backend, client = fake
    cid = backend.allocate("pytest-x").container_id
    client.containers.items[cid].fail_remove = True
    with pytest.raises(BackendError) as e:
        backend.destroy(cid)
    assert e.value.code == "destroy_failed"
    # still usable, and not marked as "destroying" forever
    assert backend.inject(cid, inject_req("/opt/still-works.txt")).ok
    assert backend.report(cid).state == "running"
    client.containers.items[cid].fail_remove = False
    assert backend.destroy(cid).destroyed is True


def test_chown_failure_is_rolled_back(fake):
    backend, client = fake
    cid = backend.allocate("pytest-y").container_id
    client.containers.items[cid].fail_chown = True
    with pytest.raises(BackendError) as e:
        backend.inject(
            cid, inject_req("/home/deploy/new/x.txt", owner="1001", group="1001")
        )
    assert e.value.code == "inject_failed"
    c = client.containers.items[cid]
    assert (
        c.exec_run(["test", "-e", "/home/deploy"]).exit_code != 0
    )  # everything we added is gone


def test_destroy_during_report_shows_destroying(fake):
    backend, _ = fake
    cid = backend.allocate("pytest-z").container_id
    backend._destroying.add(cid)
    assert backend.report(cid).state == "destroying"
    with pytest.raises(BackendError):  # inject is refused while destroying
        backend.inject(cid, inject_req("/opt/a.txt"))


def test_list_containers_excludes_stopped_unmanaged_and_destroying(fake):
    backend, client = fake
    running_cid = backend.allocate("pytest-run").container_id
    stopped_cid = backend.allocate("pytest-stop").container_id
    destroying_cid = backend.allocate("pytest-dest").container_id

    client.containers.items[stopped_cid].status = "exited"
    backend._destroying.add(destroying_cid)
    client.containers.run("ubuntu:24.04", name="unmanaged-box", labels={})

    listed = backend.list_containers().containers
    assert [c.container_id for c in listed] == [running_cid]
