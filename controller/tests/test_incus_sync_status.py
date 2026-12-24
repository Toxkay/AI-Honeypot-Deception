"""Task 3 tests for IncusBackend: sync_status.json refresh at allocation."""

import json
from datetime import UTC, datetime

import pytest

from app import events
from app.backends import incus_backend as ib
from common.events import Event, EventType

from .test_incus_task5 import FakeIncus

WARM_CID = "decoy-aaaaaaaa"


class SyncFakeIncus(FakeIncus):
    def __init__(self):
        super().__init__()
        self.fail_cat = False
        self.fail_sync_push = False

    def _exec(self, c):
        if c[0] == "cat" and c[-1] == ib.SYNC_STATUS_PATH:
            if self.fail_cat:
                raise ib.IncusError("No such file or directory")
            rec = self.files.get(ib.SYNC_STATUS_PATH)
            if not rec:
                raise ib.IncusError("No such file or directory")
            return rec["data"].decode("utf-8")
        return super()._exec(c)

    def __call__(self, *args, timeout=30):
        if (
            self.fail_sync_push
            and len(args) >= 4
            and args[0] == "file"
            and args[1] == "push"
            and args[3].endswith(ib.SYNC_STATUS_PATH)
        ):
            raise ib.IncusError("push denied")
        return super().__call__(*args, timeout=timeout)


@pytest.fixture
def env(monkeypatch, tmp_path):
    fake = SyncFakeIncus()
    fake.add(WARM_CID, **{ib.POOL_KEY: "warm"})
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
    b = ib.IncusBackend(evidence_dir=str(tmp_path))
    b.close()
    yield b, fake, sent
    b.close()
    events.set_sink(None)


def test_allocate_refreshes_sync_status_preserving_fields(env):
    b, fake, sent = env
    before = datetime.now(UTC)
    resp = b.allocate("id-sync-1")
    after = datetime.now(UTC)

    assert resp.reused is False
    assert resp.container_id == WARM_CID

    rec = fake.files[ib.SYNC_STATUS_PATH]
    assert rec["uid"] == 0
    assert rec["gid"] == 999
    assert rec["mode"] == "0644"

    payload = json.loads(rec["data"].decode("utf-8"))
    assert payload["source_host"] == "alex-db01.corp.vessara.com"
    assert payload["status"] == "ok"
    ts_str = payload["last_sync_at"]
    assert ts_str.endswith("Z")
    ts = datetime.strptime(ts_str, ib.SYNC_UTC_FORMAT).replace(tzinfo=UTC)
    assert abs((ts - before).total_seconds()) < 60
    assert abs((after - ts).total_seconds()) < 60
    assert not any(
        Event.model_validate_json(raw).type == EventType.CONTAINER_ERROR for raw in sent
    )


def test_allocate_reused_does_not_refresh_sync_status(env):
    b, fake, _ = env
    first = b.allocate("id-sync-2")
    assert first.reused is False

    fake.calls.clear()
    second = b.allocate("id-sync-2")
    assert second.reused is True
    assert second.container_id == first.container_id
    assert not any(
        len(c) >= 4
        and c[0] == "file"
        and c[1] == "push"
        and c[3].endswith(ib.SYNC_STATUS_PATH)
        for c in fake.calls
    )


def test_sync_status_failure_does_not_fail_allocate_and_emits_error(env):
    b, fake, sent = env
    fake.fail_sync_push = True

    resp = b.allocate("id-sync-err")
    assert resp.reused is False
    assert resp.container_id == WARM_CID

    errs = [
        e
        for raw in sent
        if (e := Event.model_validate_json(raw)).type == EventType.CONTAINER_ERROR
    ]
    assert len(errs) == 1
    assert errs[0].payload["operation"] == "sync_status"
    assert errs[0].payload["container_id"] == resp.container_id
    assert errs[0].identity_id == "id-sync-err"


def test_sync_status_missing_file_uses_defaults(env):
    b, fake, sent = env
    fake.fail_cat = True

    resp = b.allocate("id-sync-missing")
    assert resp.reused is False

    rec = fake.files[ib.SYNC_STATUS_PATH]
    assert rec["uid"] == 0
    assert rec["gid"] == 999
    assert rec["mode"] == "0644"
    payload = json.loads(rec["data"].decode("utf-8"))
    assert payload["source_host"] == ib.DEFAULT_SYNC_SOURCE_HOST
    assert payload["status"] == "ok"
    assert payload["last_sync_at"].endswith("Z")
    datetime.strptime(payload["last_sync_at"], ib.SYNC_UTC_FORMAT)
    assert not any(
        Event.model_validate_json(raw).type == EventType.CONTAINER_ERROR for raw in sent
    )
