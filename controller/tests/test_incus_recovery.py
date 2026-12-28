"""Task 7 tests for IncusBackend: startup cleanup and restart recovery."""

import json

import pytest

from app import events
from app.backends import incus_backend as ib

from .test_incus_zfs_diff import SnapFakeIncus


@pytest.fixture
def fake_host(monkeypatch):
    fake = SnapFakeIncus()
    monkeypatch.setattr(ib, "_incus", fake)
    monkeypatch.setattr(ib, "_ssh_ready", lambda ip: True)
    monkeypatch.setattr(ib, "_healthz_ok", lambda ip: True)
    sent: list[str] = []
    events.set_sink(sent.append)
    yield fake, sent
    events.set_sink(None)


def test_startup_deletes_stale_creating_and_keeps_warm_and_allocated(
    fake_host, tmp_path
):
    fake, _ = fake_host
    fake.add("decoy-11111111", **{ib.POOL_KEY: "creating"})
    fake.add("decoy-22222222", **{ib.POOL_KEY: "warm"})
    fake.add(
        "decoy-33333333",
        **{ib.POOL_KEY: "allocated", ib.IDENTITY_KEY: "id-live"},
    )

    b = ib.IncusBackend(evidence_dir=str(tmp_path / "ev"))
    b.close()

    assert "decoy-11111111" in fake.deleted
    assert "decoy-11111111" not in fake.cfg
    assert "decoy-22222222" in fake.cfg
    assert "decoy-33333333" in fake.cfg


def test_restart_recovers_allocations_and_warm_pool_from_user_keys(fake_host, tmp_path):
    fake, _ = fake_host
    fake.add("decoy-22222222", **{ib.POOL_KEY: "warm"})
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
    ev_dir = str(tmp_path / "ev")

    b1 = ib.IncusBackend(evidence_dir=ev_dir)
    first = b1.allocate("id-restart-1")
    b1.close()
    assert first.container_id == "decoy-22222222"
    assert first.reused is False

    # Simulate a controller restart with a brand-new backend instance.
    b2 = ib.IncusBackend(evidence_dir=ev_dir)
    try:
        listed = b2.list_containers().containers
        assert [(c.container_id, c.identity_id) for c in listed] == [
            ("decoy-22222222", "id-restart-1")
        ]

        reused = b2.allocate("id-restart-1")
        assert reused.reused is True
        assert reused.container_id == "decoy-22222222"

        destroyed = b2.destroy("decoy-22222222")
        assert destroyed.destroyed is True
        assert "decoy-22222222" in fake.deleted
    finally:
        b2.close()
