"""Contract tests for the Backend (docs: Backend Interface, sections 3 and 5).

Every test runs against a fake Docker (always), real Docker (when available)
and real Incus (with RUN_INCUS_TESTS=1).
"""

import base64
import re
import subprocess
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from app.backends.incus_backend import INCUS_BIN, IncusBackend
from app.errors import BackendError
from app.models import Credential, InjectRequest


def ident() -> str:
    return f"pytest-{uuid.uuid4().hex[:10]}"


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def inject_req(path, text="hello", **kw) -> InjectRequest:
    return InjectRequest(path=path, content_b64=b64(text), **kw)


def sh(backend, cid, *cmd):
    if isinstance(backend, IncusBackend):
        r = subprocess.run(
            [INCUS_BIN, "exec", cid, "--", *cmd],
            check=False,
            capture_output=True,
            timeout=30,
        )
        return SimpleNamespace(exit_code=r.returncode, output=r.stdout + r.stderr)
    return backend._get(cid, allow_destroying=True).exec_run(list(cmd))


def stat(backend, cid, path):
    r = sh(backend, cid, "stat", "-c", "%a %u %g %Y", path)
    assert r.exit_code == 0, r.output
    mode, uid, gid, mtime = r.output.decode().split()
    return mode, int(uid), int(gid), int(mtime)


@pytest.fixture
def decoy(backend):
    cid = backend.allocate(ident()).container_id
    yield cid
    backend.destroy(cid)


# ------------------------------------------------------------------ allocate
def test_allocate_returns_expected_shape(backend):
    r = backend.allocate(ident())
    try:
        assert re.fullmatch(r"decoy-[0-9a-f]{8}", r.container_id)
        assert r.reused is False
        assert r.ssh_port == 22
        assert r.ip
    finally:
        backend.destroy(r.container_id)


def test_allocate_is_idempotent_per_identity(backend):
    identity = ident()
    first = backend.allocate(identity)
    try:
        second = backend.allocate(identity)
        assert second.container_id == first.container_id
        assert second.reused is True
    finally:
        backend.destroy(first.container_id)


def test_different_identities_get_different_containers(backend):
    a, b = backend.allocate(ident()), backend.allocate(ident())
    try:
        assert a.container_id != b.container_id
    finally:
        backend.destroy(a.container_id)
        backend.destroy(b.container_id)


def test_allocate_with_credentials_and_reuse_ignores_credentials(backend):
    identity = ident()
    first = backend.allocate(
        identity,
        credentials=[Credential(username="deploy", password="ContractTestPw!99")],
    )
    try:
        assert first.reused is False
        second = backend.allocate(
            identity,
            credentials=[Credential(username="deploy", password="OtherTestPw!88")],
        )
        assert second.container_id == first.container_id
        assert second.reused is True
    finally:
        backend.destroy(first.container_id)


# -------------------------------------------------------------------- inject
def test_inject_applies_owner_mode_and_mtime(backend, decoy):
    when = datetime(2026, 10, 12, 9, 14, tzinfo=UTC)
    r = backend.inject(
        decoy,
        inject_req(
            "/home/notes.txt",
            "db pass hunter 2\n",
            mode="0600",
            owner="1001",
            group="1001",
            mtime=when,
        ),
    )
    assert r.ok and r.path == "/home/notes.txt"
    assert stat(backend, decoy, "/home/notes.txt") == (
        "600",
        1001,
        1001,
        int(when.timestamp()),
    )
    assert (
        sh(backend, decoy, "cat", "/home/notes.txt").output.decode()
        == "db pass hunter 2\n"
    )


def test_inject_never_relies_on_defaults(backend, decoy):
    """Spike finding: a push without owner and mode gave the wrong owner and the source mode."""
    backend.inject(decoy, inject_req("/opt/a.txt"))
    assert stat(backend, decoy, "/opt/a.txt")[:3] == ("644", 0, 0)


def test_inject_refuses_to_overwrite(backend, decoy):
    backend.inject(decoy, inject_req("/opt/once.txt", "first"))
    with pytest.raises(BackendError) as e:
        backend.inject(decoy, inject_req("/opt/once.txt", "second"))
    assert e.value.code == "path_exists"
    assert sh(backend, decoy, "cat", "/opt/once.txt").output.decode() == "first"


def test_inject_creates_missing_parents_owned_like_the_file(backend, decoy):
    """Spike finding: created folders get the file's uid and gid and mode 0750."""
    backend.inject(
        decoy,
        inject_req("/home/pytestuser/newdir/sub/x.txt", owner="1001", group="1001"),
    )
    for folder in (
        "/home/pytestuser",
        "/home/pytestuser/newdir",
        "/home/pytestuser/newdir/sub",
    ):
        assert stat(backend, decoy, folder)[:3] == ("750", 1001, 1001)


@pytest.mark.parametrize(
    "bad",
    [
        "relative.txt",
        "/etc/passwd",
        "/home/../etc/x",
        "/home//x",
        "/home/x/",
        "/opt",
        "/home/./x",
    ],
)
def test_inject_rejects_bad_paths(backend, decoy, bad):
    with pytest.raises(BackendError) as e:
        backend.inject(decoy, inject_req(bad))
    assert e.value.code == "path_invalid"


def test_inject_refuses_paths_that_go_through_a_symlink(backend, decoy):
    assert sh(backend, decoy, "ln", "-s", "/etc", "/home/link").exit_code == 0
    with pytest.raises(BackendError) as e:
        backend.inject(decoy, inject_req("/home/link/evil.txt"))
    assert e.value.code == "path_invalid"
    assert sh(backend, decoy, "test", "-e", "/etc/evil.txt").exit_code != 0


def test_inject_refuses_a_symlink_as_target(backend, decoy):
    assert (
        sh(backend, decoy, "ln", "-s", "/etc/hostname", "/home/target").exit_code == 0
    )
    with pytest.raises(BackendError) as e:
        backend.inject(decoy, inject_req("/home/target"))
    assert e.value.code == "path_exists"


def test_inject_unknown_user_fails_and_leaves_nothing(backend, decoy):
    with pytest.raises(BackendError) as e:
        backend.inject(decoy, inject_req("/opt/ghost.txt", owner="nosuchuser"))
    assert e.value.code == "inject_failed"
    assert sh(backend, decoy, "test", "-e", "/opt/ghost.txt").exit_code != 0


def test_group_names_are_looked_up_as_groups(backend, decoy):
    """`id -g NAME` takes a user name. A group like adm (no user adm) must still work."""
    backend.inject(decoy, inject_req("/opt/g.txt", owner="root", group="adm"))
    assert stat(backend, decoy, "/opt/g.txt")[2] == 4


# -------------------------------------------------------------------- report
def test_report_shape(backend):
    identity = ident()
    cid = backend.allocate(identity).container_id
    try:
        r = backend.report(cid)
        assert r.container_id == cid and r.identity_id == identity
        assert r.state == "running"
        assert r.uptime_s >= 0
        assert set(r.resources.model_dump()) == {
            "cpu_pct",
            "mem_bytes",
            "disk_bytes",
            "processes",
        }
    finally:
        backend.destroy(cid)


# ----------------------------------------------------------- list_containers
def test_list_containers_returns_running_managed_decoys(backend):
    id_a, id_b = ident(), ident()
    a, b = backend.allocate(id_a), backend.allocate(id_b)
    try:
        listed = {c.container_id: c for c in backend.list_containers().containers}
        assert a.container_id in listed and b.container_id in listed
        assert listed[a.container_id].identity_id == id_a
        assert listed[a.container_id].state == "running"
        assert listed[a.container_id].ip
        assert listed[a.container_id].created_at

        backend.destroy(a.container_id)
        after = {c.container_id for c in backend.list_containers().containers}
        assert a.container_id not in after
        assert b.container_id in after
    finally:
        backend.destroy(a.container_id)
        backend.destroy(b.container_id)


# ------------------------------------------------------------------- destroy
def test_destroy_is_idempotent_and_ends_the_container(backend):
    cid = backend.allocate(ident()).container_id
    first = backend.destroy(cid)
    assert first.destroyed is True
    assert backend.destroy(cid).destroyed is True  # second call is fine
    for call in (
        lambda: backend.report(cid),
        lambda: backend.inject(cid, inject_req("/opt/x")),
    ):
        with pytest.raises(BackendError) as e:
            call()
        assert e.value.code == "not_found"


def test_destroy_saves_the_diff_first(backend, tmp_path):
    cid = backend.allocate(ident()).container_id
    assert backend.destroy(cid).diff_saved is True
    assert (tmp_path / "evidence" / f"{cid}.diff.json").exists()


@pytest.mark.parametrize("cid", ["decoy-00000000", "not-an-id", "../etc"])
def test_unknown_container_is_not_found(backend, cid):
    with pytest.raises(BackendError) as e:
        backend.report(cid)
    assert e.value.code == "not_found"
    assert backend.destroy(cid).destroyed is True  # nothing to destroy is still ok
