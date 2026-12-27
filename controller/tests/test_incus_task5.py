"""Task 5 tests for IncusBackend: inject, report, destroy, list, backstop.

`_incus` is replaced by a tiny in-memory fake, so these run without Incus.
"""

import base64
import json
from datetime import UTC, datetime, timedelta

import pytest

from app.backends import incus_backend as ib
from app.errors import BackendError
from app.models import InjectRequest


class FakeIncus:
    def __init__(self):
        self.cfg = {}  # name -> config dict
        self.dirs = {"/", "/home", "/opt", "/tmp", "/home/deploy"}
        self.files = {}  # path -> dict(mode, uid, gid, data)
        self.links = {}  # path -> target
        self.dirmeta = {}  # path -> (mode, uid, gid)
        self.deleted = []
        self.snapshots = []
        self.fail_push = False
        self.fail_delete = 0
        self.calls = []

    def add(self, name, **config):
        self.cfg[name] = config

    def rows(self):
        return [
            {
                "name": n,
                "status": "Running",
                "config": c,
                "created_at": "2026-12-08T10:00:00Z",
                "last_used_at": "2026-12-08T10:00:00Z",
                "state": {
                    "network": {
                        "eth0": {
                            "addresses": [
                                {
                                    "family": "inet",
                                    "scope": "global",
                                    "address": "10.77.0.5",
                                }
                            ]
                        }
                    },
                    "cpu": {"usage": 0},
                    "memory": {"usage": 1234},
                    "disk": {"root": {"usage": 5678}},
                    "processes": 7,
                },
            }
            for n, c in self.cfg.items()
        ]

    def __call__(self, *args, timeout=30):
        self.calls.append(args)
        a = list(args)
        if a[0] == "list":
            return json.dumps(self.rows())
        if a[:2] == ["config", "set"]:
            k, v = a[3].split("=", 1)
            self.cfg[a[2]][k] = v
            return ""
        if a[:2] == ["snapshot", "create"]:
            self.snapshots.append((a[2], a[3]))
            return ""
        if a[0] == "delete":
            if self.fail_delete:
                self.fail_delete -= 1
                raise ib.IncusError("delete failed")
            self.cfg.pop(a[2], None)
            self.deleted.append(a[2])
            return ""
        if a[:2] == ["file", "push"]:
            if self.fail_push:
                raise ib.IncusError("push failed")
            src, dest = a[2], a[3]
            path = "/" + dest.split("/", 1)[1]
            opt = {a[i]: a[i + 1] for i in range(4, len(a), 2)}
            with open(src, "rb") as source_file:
                data = source_file.read()
            self.files[path] = {
                "mode": opt["--mode"],
                "uid": int(opt["--uid"]),
                "gid": int(opt["--gid"]),
                "data": data,
            }
            return ""
        if a[0] == "exec":
            return self._exec(a[a.index("--") + 1 :])
        raise AssertionError(f"unexpected incus call {a}")

    def _exec(self, c):
        if c[0] == "getent":
            ids = {"root": "0", "deploy": "1000", "backup": "1002", "portal": "999"}
            if c[2] not in ids:
                raise ib.IncusError("no such entry")
            return f"{c[2]}:x:{ids[c[2]]}:{ids[c[2]]}::/home/{c[2]}:/bin/bash"
        if c[0] == "sh":  # _yes(): script, "sh", path
            path, script = c[-1], c[2]
            if "-d" in script:
                ok = path in self.dirs
            else:
                ok = path in self.files or path in self.dirs or path in self.links
            return "yes" if ok else "no"
        if c[0] == "readlink":
            p = c[-1]
            return self.links.get(p, p)
        if c[0] == "install":
            mode, uid, gid, d = c[3], c[5], c[7], c[8]
            self.dirs.add(d)
            self.dirmeta[d] = (mode, int(uid), int(gid))
            return ""
        if c[0] == "rm":
            target = c[-1]
            self.dirs = {d for d in self.dirs if not d.startswith(target)}
            self.files = {
                f: v for f, v in self.files.items() if not f.startswith(target)
            }
            return ""
        if c[0] == "touch":
            self.files[c[-1]]["mtime"] = int(c[2].lstrip("@"))
            return ""
        raise AssertionError(f"unexpected exec {c}")


@pytest.fixture
def env(monkeypatch, tmp_path):
    fake = FakeIncus()
    monkeypatch.setattr(ib, "_incus", fake)
    monkeypatch.setenv("POOL_SIZE", "0")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "ev"))
    sent = []
    from app import events

    events.set_sink(sent.append)
    fake.add(
        "decoy-aaaaaaaa",
        **{
            ib.POOL_KEY: "allocated",
            ib.IDENTITY_KEY: "id-1",
            ib.ALLOCATED_AT_KEY: datetime.now(UTC).isoformat(),
        },
    )
    backend = ib.IncusBackend()
    yield backend, fake, sent
    backend.close()
    events.set_sink(None)


CID = "decoy-aaaaaaaa"


def req(path, text="hi", **kw):
    return InjectRequest(
        path=path, content_b64=base64.b64encode(text.encode()).decode(), **kw
    )


# ---------------------------------------------------------------- inject
def test_inject_applies_owner_group_mode_and_mtime(env):
    b, fake, _ = env
    r = b.inject(
        CID,
        req(
            "/home/deploy/n.txt",
            owner="deploy",
            group="deploy",
            mode="0640",
            mtime=datetime(2026, 1, 1, tzinfo=UTC),
        ),
    )
    assert r.ok and r.mtime_set is True
    f = fake.files["/home/deploy/n.txt"]
    assert (f["mode"], f["uid"], f["gid"]) == ("0640", 1000, 1000)
    assert f["mtime"] == int(datetime(2026, 1, 1, tzinfo=UTC).timestamp())


def test_inject_refuses_overwrite(env):
    b, fake, _ = env
    b.inject(CID, req("/tmp/a"))
    with pytest.raises(BackendError) as e:
        b.inject(CID, req("/tmp/a"))
    assert e.value.code == "path_exists"
    assert fake.files["/tmp/a"]["data"] == b"hi"  # untouched


def test_inject_missing_parents_get_0750_and_file_owner(env):
    b, fake, _ = env
    b.inject(CID, req("/opt/x/y/f.txt", owner="portal", group="portal"))
    assert fake.dirmeta["/opt/x"] == ("0750", 999, 999)
    assert fake.dirmeta["/opt/x/y"] == ("0750", 999, 999)


def test_inject_refuses_symlinked_ancestor(env):
    b, fake, _ = env
    fake.links["/home/deploy"] = "/etc"
    with pytest.raises(BackendError) as e:
        b.inject(CID, req("/home/deploy/f"))
    assert e.value.code == "path_invalid"
    assert not fake.files


def test_inject_refuses_dangling_symlink_target(env):
    b, fake, _ = env
    fake.links["/tmp/l"] = "/nowhere"
    with pytest.raises(BackendError) as e:
        b.inject(CID, req("/tmp/l"))
    assert e.value.code == "path_exists"


@pytest.mark.parametrize("mode", ["4755", "2755", "1777", "u+s", "0999"])
def test_inject_refuses_setuid_setgid_sticky(mode):
    with pytest.raises(ValueError):
        req("/tmp/a", mode=mode)


def test_inject_5mib_cap():
    big = base64.b64encode(b"x" * (5 * 1024 * 1024 + 1)).decode()
    with pytest.raises(ValueError):
        InjectRequest(path="/tmp/a", content_b64=big)
    ok = base64.b64encode(b"x" * (5 * 1024 * 1024)).decode()
    InjectRequest(path="/tmp/a", content_b64=ok)


@pytest.mark.parametrize(
    "p", ["tmp/a", "/tmp/../etc/passwd", "/etc/passwd", "/tmp", "/tmp//a", "/tmp/a/"]
)
def test_inject_bad_paths(env, p):
    b, _, _ = env
    with pytest.raises(BackendError) as e:
        b.inject(CID, req(p))
    assert e.value.code == "path_invalid"


def test_inject_failed_push_cleans_up(env):
    b, fake, _ = env
    fake.fail_push = True
    with pytest.raises(BackendError) as e:
        b.inject(CID, req("/opt/new/dir/f"))
    assert e.value.code == "inject_failed"
    assert "/opt/new" not in fake.dirs


def test_inject_unknown_or_warm_container_is_not_found(env):
    b, fake, _ = env
    fake.add("decoy-bbbbbbbb", **{ib.POOL_KEY: "warm"})
    for cid in ("decoy-cccccccc", "decoy-bbbbbbbb", "nope"):
        with pytest.raises(BackendError) as e:
            b.inject(cid, req("/tmp/a"))
        assert e.value.code == "not_found"


# ---------------------------------------------------------------- report
def test_report_fields(env):
    b, _, _ = env
    r = b.report(CID)
    assert r.container_id == CID and r.identity_id == "id-1"
    assert r.state == "running"
    assert r.uptime_s > 0
    assert (r.resources.mem_bytes, r.resources.disk_bytes, r.resources.processes) == (
        1234,
        5678,
        7,
    )


def test_report_unknown_is_not_found(env):
    with pytest.raises(BackendError) as e:
        env[0].report("decoy-cccccccc")
    assert e.value.code == "not_found"


# ---------------------------------------------------------------- list
def test_list_only_allocated_running(env):
    b, fake, _ = env
    fake.add("decoy-bbbbbbbb", **{ib.POOL_KEY: "warm"})
    ids = [c.container_id for c in b.list_containers().containers]
    assert ids == [CID]


# ---------------------------------------------------------------- destroy
def test_destroy_saves_diff_deletes_and_emits(env, monkeypatch):
    b, fake, sent = env
    monkeypatch.setattr(b, "_save_diff", lambda n, i: True)
    r = b.destroy(CID)
    assert r.destroyed and r.diff_saved
    assert CID in fake.deleted
    ev = json.loads(sent[-1])
    assert ev["type"] == "container_destroyed"
    assert ev["payload"] == {"container_id": CID, "diff_saved": True}


def test_destroy_marks_destroying_before_delete(env, monkeypatch):
    b, fake, _ = env
    seen = {}

    def spy(name, identity):
        seen["pool"] = fake.cfg[name][ib.POOL_KEY]  # state at the moment the diff runs
        return True

    monkeypatch.setattr(b, "_save_diff", spy)
    b.destroy(CID)
    assert seen["pool"] == "destroying"


def test_destroy_deletes_even_if_diff_fails(env):
    b, fake, sent = env  # ZFS_CONTAINERS_DATASET is unset, so the diff fails
    r = b.destroy(CID)
    assert r.destroyed and r.diff_saved is False
    assert CID in fake.deleted
    assert json.loads(sent[-1])["payload"]["diff_saved"] is False


def test_destroy_is_idempotent(env):
    b, _, sent = env
    b.destroy(CID)
    n = len(sent)
    again = b.destroy(CID)
    assert again.destroyed and again.diff_saved is False
    assert len(sent) == n  # no second event


def test_destroy_retries_delete(env, monkeypatch):
    b, fake, _ = env
    monkeypatch.setattr(ib.time, "sleep", lambda s: None)
    fake.fail_delete = 2
    assert b.destroy(CID).destroyed


def test_destroy_failed_after_three_attempts(env, monkeypatch):
    b, fake, _ = env
    monkeypatch.setattr(ib.time, "sleep", lambda s: None)
    fake.fail_delete = 5
    with pytest.raises(BackendError) as e:
        b.destroy(CID)
    assert e.value.code == "destroy_failed"


def test_destroy_never_touches_pool_members(env):
    b, fake, _ = env
    fake.add("decoy-bbbbbbbb", **{ib.POOL_KEY: "warm"})
    with pytest.raises(BackendError):
        b.destroy("decoy-bbbbbbbb")
    assert "decoy-bbbbbbbb" in fake.cfg


# -------------------------------------------------------------- backstop
def test_backstop_destroys_after_cap_and_retries_failed_destroys(env):
    b, fake, _ = env
    old = (datetime.now(UTC) - timedelta(seconds=b.max_age_s + 5)).isoformat()
    fake.add(
        "decoy-dddddddd",
        **{ib.POOL_KEY: "allocated", ib.IDENTITY_KEY: "old", ib.ALLOCATED_AT_KEY: old},
    )
    fake.add("decoy-eeeeeeee", **{ib.POOL_KEY: "destroying", ib.IDENTITY_KEY: "x"})
    b._backstop_once()
    assert "decoy-dddddddd" in fake.deleted and "decoy-eeeeeeee" in fake.deleted
    assert CID not in fake.deleted  # young container left alone
