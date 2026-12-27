"""Task 6 tests for IncusBackend: host-side zfs diff -H -F -t overlay evidence."""

import json
from datetime import UTC, datetime

import pytest

from app import events
from app.backends import incus_backend as ib
from common.events import Event, EventType

from .test_incus_sync_status import SyncFakeIncus

CID = "decoy-aaaaaaaa"
BASE = f"/var/lib/incus/storage-pools/warm-pool/containers/{CID}"
TS_EPOCH = "1798390620.0"
TS_ISO = datetime.fromtimestamp(float(TS_EPOCH), tz=UTC).isoformat()


class SnapFakeIncus(SyncFakeIncus):
    def __init__(self):
        super().__init__()
        self.fail_snapshot = False

    def __call__(self, *args, timeout=30, stdin=None):
        if self.fail_snapshot and list(args[:2]) == ["snapshot", "create"]:
            raise ib.IncusError("snapshot failed")
        return super().__call__(*args, timeout=timeout)


@pytest.fixture
def env(monkeypatch, tmp_path):
    fake = SnapFakeIncus()
    fake.add(CID, **{ib.POOL_KEY: "warm"})
    fake.files[ib.SYNC_STATUS_PATH] = {
        "mode": "0644",
        "uid": 0,
        "gid": 999,
        "data": json.dumps(
            {
                "last_sync_at": "2026-12-03T06:00:00Z",
                "source_host": "alex-db01.corp.vessara.com",
                "status": "ok",
            }
        ).encode("utf-8"),
    }
    monkeypatch.setattr(ib, "_incus", fake)
    monkeypatch.setattr(ib, "_ssh_ready", lambda ip: True)
    monkeypatch.setattr(ib, "_healthz_ok", lambda ip: True)
    sent: list[str] = []
    events.set_sink(sent.append)
    b = ib.IncusBackend(evidence_dir=str(tmp_path / "ev"))
    b.close()
    yield b, fake, sent
    b.close()
    events.set_sink(None)


def test_parse_zfs_diff_filters_noise_dirs_and_decodes_escapes():
    raw = "\n".join(
        [
            f"{TS_EPOCH}\tM\tF\t{BASE}/rootfs/etc/hostname",
            f"{TS_EPOCH}\tM\t/\t{BASE}/rootfs/home/deploy",
            f"{TS_EPOCH}\tM\t/\t{BASE}/rootfs/tmp",
            f"{TS_EPOCH}\t+\t/\t{BASE}/rootfs/tmp/loot",
            f"{TS_EPOCH}\t-\t/\t{BASE}/rootfs/tmp/old_dir",
            f"{TS_EPOCH}\t+\tF\t{BASE}/rootfs/tmp/my\\0040notes.txt",
            f"{TS_EPOCH}\t-\tF\t{BASE}/rootfs/home/deploy/HANDOVER.txt",
            f"{TS_EPOCH}\tR\tF\t{BASE}/rootfs/tmp/old.txt\t{BASE}/rootfs/tmp/renamed.txt",
            f"{TS_EPOCH}\tM\tF\t{BASE}/backup.yaml",
            f"{TS_EPOCH}\tM\tF\t{BASE}(on_delete_queue)",
            f"{TS_EPOCH}\t+\tF\t{BASE}/rootfs/run/utmp",
            f"{TS_EPOCH}\tM\tF\t{BASE}/rootfs/var/log/journal/abc123/system.journal",
            f"{TS_EPOCH}\t+\tF\t{BASE}/rootfs/tmp/systemd-private-xyz-portal.service/tmp/x",
        ]
    )
    entries, truncated = ib._parse_zfs_diff(raw)
    assert truncated is False
    assert entries == [
        {"change": "modified", "type": "file", "path": "/etc/hostname", "ts": TS_ISO},
        {"change": "added", "type": "dir", "path": "/tmp/loot", "ts": TS_ISO},
        {"change": "deleted", "type": "dir", "path": "/tmp/old_dir", "ts": TS_ISO},
        {"change": "added", "type": "file", "path": "/tmp/my notes.txt", "ts": TS_ISO},
        {
            "change": "deleted",
            "type": "file",
            "path": "/home/deploy/HANDOVER.txt",
            "ts": TS_ISO,
        },
        {
            "change": "renamed",
            "type": "file",
            "path": "/tmp/old.txt",
            "new_path": "/tmp/renamed.txt",
            "ts": TS_ISO,
        },
    ]


def test_parse_zfs_diff_truncates_at_max_entries(monkeypatch):
    monkeypatch.setattr(ib, "MAX_DIFF_ENTRIES", 2)
    raw = "\n".join(f"{TS_EPOCH}\t+\tF\t{BASE}/rootfs/tmp/f{i}.txt" for i in range(5))
    entries, truncated = ib._parse_zfs_diff(raw)
    assert truncated is True
    assert len(entries) == 2
    assert [e["path"] for e in entries] == ["/tmp/f0.txt", "/tmp/f1.txt"]


def test_allocate_creates_alloc_snapshot_once_and_reuse_skips(env):
    b, fake, _ = env
    first = b.allocate("id-zfs-1")
    assert first.reused is False
    assert fake.snapshots == [(CID, ib.ALLOC_SNAPSHOT)]

    second = b.allocate("id-zfs-1")
    assert second.reused is True
    assert fake.snapshots == [(CID, ib.ALLOC_SNAPSHOT)]


def test_alloc_snapshot_failure_does_not_fail_allocate(env):
    b, fake, sent = env
    fake.fail_snapshot = True

    resp = b.allocate("id-zfs-snap-err")
    assert resp.reused is False
    assert resp.container_id == CID

    errs = [
        e
        for raw in sent
        if (e := Event.model_validate_json(raw)).type == EventType.CONTAINER_ERROR
    ]
    assert len(errs) == 1
    assert errs[0].payload["operation"] == "save_diff"
    assert errs[0].payload["container_id"] == CID


def test_destroy_writes_host_side_zfs_diff_and_catches_deletions(env, monkeypatch):
    b, fake, sent = env
    b.allocate("id-zfs-2")
    raw = "\n".join(
        [
            f"{TS_EPOCH}\t+\tF\t{BASE}/rootfs/tmp/my\\0040new.txt",
            f"{TS_EPOCH}\t-\tF\t{BASE}/rootfs/home/deploy/HANDOVER.txt",
            f"{TS_EPOCH}\tM\t/\t{BASE}/rootfs/home/deploy",
            f"{TS_EPOCH}\tM\tF\t{BASE}/rootfs/etc/hostname",
        ]
    )
    monkeypatch.setattr(ib, "_zfs_diff", lambda name: raw)

    resp = b.destroy(CID)
    assert resp.destroyed is True
    assert resp.diff_saved is True
    assert CID in fake.deleted

    diff_path = f"{b.evidence_dir}/{CID}.diff.json"
    with open(diff_path, encoding="utf-8") as f:
        saved = json.load(f)
    assert saved["method"] == "zfs_diff"
    assert saved["truncated"] is False
    assert saved["entries"] == [
        {"change": "added", "type": "file", "path": "/tmp/my new.txt", "ts": TS_ISO},
        {
            "change": "deleted",
            "type": "file",
            "path": "/home/deploy/HANDOVER.txt",
            "ts": TS_ISO,
        },
        {"change": "modified", "type": "file", "path": "/etc/hostname", "ts": TS_ISO},
    ]
    assert json.loads(sent[-1])["type"] == "container_destroyed"


def test_destroy_deletes_even_when_zfs_diff_fails_and_is_idempotent(env, monkeypatch):
    b, fake, sent = env
    b.allocate("id-zfs-3")

    def boom(name):
        raise ib.IncusError("zfs failed")

    monkeypatch.setattr(ib, "_zfs_diff", boom)

    first = b.destroy(CID)
    assert first.destroyed is True
    assert first.diff_saved is False
    assert CID in fake.deleted
    errs = [
        e
        for raw in sent
        if (e := Event.model_validate_json(raw)).type == EventType.CONTAINER_ERROR
    ]
    assert len(errs) == 1
    assert errs[0].payload["operation"] == "save_diff"

    n = len(sent)
    second = b.destroy(CID)
    assert second.destroyed is True
    assert second.diff_saved is False
    assert len(sent) == n
