"""Task 2 tests for IncusBackend: container_error and container_resources events."""

import base64
import json

import pytest

from app import events
from app.backends import incus_backend as ib
from app.errors import BackendError
from app.models import InjectRequest
from common.events import Door, Event, EventType

from .test_incus_task5 import FakeIncus

CID = "decoy-aaaaaaaa"


@pytest.fixture
def env(monkeypatch, tmp_path):
    fake = FakeIncus()
    fake.add(CID, **{ib.POOL_KEY: "allocated", ib.IDENTITY_KEY: "id-1"})
    monkeypatch.setattr(ib, "_incus", fake)
    monkeypatch.setattr(ib.time, "sleep", lambda s: None)
    sent: list[str] = []
    events.set_sink(sent.append)
    b = ib.IncusBackend(evidence_dir=str(tmp_path))
    b.close()  # stop background threads immediately; tests drive loops directly
    yield b, fake, sent
    b.close()
    events.set_sink(None)


def _parsed(sent: list[str], event_type: EventType) -> list[Event]:
    out = []
    for raw in sent:
        e = Event.model_validate_json(raw)
        if e.type == event_type:
            out.append(e)
    return out


# -------------------------------------------------------------- config
def test_resources_interval_default_and_minimum(monkeypatch, tmp_path):
    fake = FakeIncus()
    monkeypatch.setattr(ib, "_incus", fake)
    monkeypatch.delenv("RESOURCES_INTERVAL_SECONDS", raising=False)
    b = ib.IncusBackend(evidence_dir=str(tmp_path))
    b.close()
    assert b.resources_interval_s == 30

    monkeypatch.setenv("RESOURCES_INTERVAL_SECONDS", "5")
    b = ib.IncusBackend(evidence_dir=str(tmp_path))
    b.close()
    assert b.resources_interval_s == 5

    monkeypatch.setenv("RESOURCES_INTERVAL_SECONDS", "4")
    with pytest.raises(ValueError, match="RESOURCES_INTERVAL_SECONDS"):
        ib.IncusBackend(evidence_dir=str(tmp_path))


# -------------------------------------------------------------- container_resources
def test_resources_loop_emits_once_per_interval(env, monkeypatch):
    b, _, sent = env
    b.resources_interval_s = 12
    waits: list[float] = []
    calls = 0

    def fake_wait(timeout):
        nonlocal calls
        waits.append(timeout)
        calls += 1
        return calls > 3  # run body 3 times, then stop

    monkeypatch.setattr(b._stop, "wait", fake_wait)
    b._resources_loop()

    assert waits == [12, 12, 12, 12]
    res_events = _parsed(sent, EventType.CONTAINER_RESOURCES)
    assert len(res_events) == 3
    for e in res_events:
        assert e.door == Door.INTERNAL
        assert e.session_id is None
        assert e.identity_id == "id-1"
        assert e.payload == {
            "container_id": CID,
            "cpu_pct": 0.0,
            "mem_bytes": 1234,
            "disk_bytes": 5678,
            "processes": 7,
        }


def test_resources_once_skips_warm_destroying_and_destroyed(env):
    b, fake, sent = env
    fake.add("decoy-bbbbbbbb", **{ib.POOL_KEY: "warm"})
    fake.add("decoy-cccccccc", **{ib.POOL_KEY: "destroying", ib.IDENTITY_KEY: "id-2"})

    b._resources_once()
    res_events = _parsed(sent, EventType.CONTAINER_RESOURCES)
    assert [e.payload["container_id"] for e in res_events] == [CID]

    sent.clear()
    b.destroy(CID)
    b._resources_once()
    assert _parsed(sent, EventType.CONTAINER_RESOURCES) == []


def test_resources_once_skips_container_removed_during_sample(env, monkeypatch):
    b, fake, sent = env

    def drop_during_sleep(_):
        fake.cfg[CID][ib.POOL_KEY] = "destroying"

    monkeypatch.setattr(ib.time, "sleep", drop_during_sleep)
    b._resources_once()
    assert _parsed(sent, EventType.CONTAINER_RESOURCES) == []


# -------------------------------------------------------------- container_error
def test_save_diff_failure_emits_sanitized_container_error(env, monkeypatch):
    b, _, sent = env
    secret = "SuperSecretPathOrPassword123!"

    def boom(*args, **kwargs):
        raise ib.IncusError(f"cannot read {secret}")

    # Fail inside _save_diff without breaking destroy's config/delete steps.
    orig_incus = ib._incus

    def selective(*args, timeout=30):
        if args and args[0] == "exec" and "find" in args:
            return boom()
        return orig_incus(*args, timeout=timeout)

    monkeypatch.setattr(ib, "_incus", selective)
    r = b.destroy(CID)
    assert r.destroyed and r.diff_saved is False

    errs = _parsed(sent, EventType.CONTAINER_ERROR)
    assert len(errs) == 1
    assert errs[0].payload["container_id"] == CID
    assert errs[0].payload["operation"] == "save_diff"
    assert secret not in json.dumps(errs[0].payload)


def test_destroy_failure_emits_sanitized_container_error(env, monkeypatch):
    b, fake, sent = env
    monkeypatch.setattr(b, "_save_diff", lambda name, identity: True)
    fake.fail_delete = 5
    with pytest.raises(BackendError) as exc:
        b.destroy(CID)
    assert exc.value.code == "destroy_failed"

    errs = _parsed(sent, EventType.CONTAINER_ERROR)
    assert len(errs) == 1
    assert errs[0].payload["container_id"] == CID
    assert errs[0].payload["operation"] == "destroy"
    assert errs[0].identity_id == "id-1"


def test_refill_failure_emits_container_error(env, monkeypatch):
    b, _, sent = env
    secret = "proxy-secret-token-xyz"

    def fail_refill():
        raise ib.IncusError(f"boom {secret}")

    def fake_wait(timeout=None):
        b._stop.set()
        return True

    b._stop.clear()
    monkeypatch.setattr(b, "_refill_once", fail_refill)
    monkeypatch.setattr(b._wake, "wait", lambda timeout=30: True)
    monkeypatch.setattr(b._stop, "wait", fake_wait)

    b._refill_loop()
    errs = _parsed(sent, EventType.CONTAINER_ERROR)
    assert len(errs) == 1
    assert errs[0].payload["container_id"] is None
    assert errs[0].payload["operation"] == "refill"
    assert secret not in json.dumps(errs[0].payload)


def test_inject_failure_emits_sanitized_container_error_without_path_or_secret(
    env, monkeypatch
):
    b, _, sent = env
    secret_path = "/home/deploy/secret-pass-123"
    orig_incus = ib._incus

    def fail_exec(*args, timeout=30):
        if args and args[0] == "file" and args[1] == "push":
            raise ib.IncusError(f"failed on {secret_path} with pw=SuperSecret99")
        return orig_incus(*args, timeout=timeout)

    monkeypatch.setattr(ib, "_incus", fail_exec)
    req = InjectRequest(
        path=secret_path,
        content_b64=base64.b64encode(b"pw=SuperSecret99").decode(),
        owner="deploy",
        group="deploy",
        mode="0640",
    )
    with pytest.raises(BackendError) as exc:
        b.inject(CID, req)
    assert exc.value.code == "inject_failed"

    errs = _parsed(sent, EventType.CONTAINER_ERROR)
    assert len(errs) == 1
    assert errs[0].payload["container_id"] == CID
    assert errs[0].payload["operation"] == "inject"
    dump = json.dumps(errs[0].payload)
    assert secret_path not in dump
    assert "SuperSecret99" not in dump
    assert "secret-pass-123" not in dump


def test_expected_inject_refusals_do_not_emit_container_error(env):
    b, fake, sent = env
    fake.files["/tmp/already"] = {
        "mode": "0644",
        "uid": 0,
        "gid": 0,
        "data": b"existing",
    }
    fake.dirs.add("/home/deploy/link")
    fake.links["/home/deploy/link"] = "/etc"
    body = base64.b64encode(b"hello").decode()

    with pytest.raises(BackendError) as exc_exists:
        b.inject(
            CID,
            InjectRequest(
                path="/tmp/already",
                content_b64=body,
                owner="root",
                group="root",
                mode="0644",
            ),
        )
    assert exc_exists.value.code == "path_exists"

    with pytest.raises(BackendError) as exc_link:
        b.inject(
            CID,
            InjectRequest(
                path="/home/deploy/link/x",
                content_b64=body,
                owner="deploy",
                group="deploy",
                mode="0644",
            ),
        )
    assert exc_link.value.code == "path_invalid"

    with pytest.raises(BackendError) as exc_missing:
        b.inject(
            "decoy-99999999",
            InjectRequest(
                path="/tmp/new",
                content_b64=body,
                owner="root",
                group="root",
                mode="0644",
            ),
        )
    assert exc_missing.value.code == "not_found"

    assert _parsed(sent, EventType.CONTAINER_ERROR) == []


def test_resources_loop_survives_exception(env, monkeypatch):
    b, _, sent = env
    real_once = b._resources_once
    calls = 0

    def flaky_once():
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("transient incus hiccup")
        return real_once()

    waits = 0

    def fake_wait(timeout):
        nonlocal waits
        waits += 1
        return waits > 2

    monkeypatch.setattr(b, "_resources_once", flaky_once)
    monkeypatch.setattr(b._stop, "wait", fake_wait)

    b._resources_loop()
    assert calls == 2
    assert len(_parsed(sent, EventType.CONTAINER_RESOURCES)) == 1


def test_karim_ingest_stores_container_error_and_resources(env, monkeypatch, tmp_path):
    from observability import db as obs_db
    from observability import ingest as obs_ingest

    b, _, sent = env
    b._resources_once()

    secret_path = "/home/deploy/secret-pw-777"
    orig_incus = ib._incus

    def fail_push(*args, timeout=30):
        if args and args[0] == "file" and args[1] == "push":
            raise ib.IncusError(f"failed on {secret_path} with pw=SuperSecret777")
        return orig_incus(*args, timeout=timeout)

    monkeypatch.setattr(ib, "_incus", fail_push)
    with pytest.raises(BackendError) as exc:
        b.inject(
            CID,
            InjectRequest(
                path=secret_path,
                content_b64=base64.b64encode(b"pw=SuperSecret777").decode(),
                owner="deploy",
                group="deploy",
                mode="0640",
            ),
        )
    assert exc.value.code == "inject_failed"

    conn = obs_db.connect(str(tmp_path / "sessions.db"))
    try:
        assert len(sent) == 2
        for raw in sent:
            assert obs_ingest.handle_message(conn, {"data": raw}) == "stored"
        conn.commit()

        dead_count = conn.execute("SELECT count(*) FROM dead_letters").fetchone()[0]
        assert dead_count == 0

        rows = conn.execute(
            "SELECT type, door, session_id, payload FROM events"
        ).fetchall()
        by_type = {row[0]: row for row in rows}
        assert set(by_type) == {"container_resources", "container_error"}
        for _, door, session_id, _ in by_type.values():
            assert door == "internal"
            assert session_id is None

        err_payload_raw = by_type["container_error"][3]
        assert "secret-pw-777" not in err_payload_raw
        assert "SuperSecret777" not in err_payload_raw
        err_payload = json.loads(err_payload_raw)
        assert err_payload["operation"] == "inject"
        assert err_payload["container_id"] == CID
    finally:
        conn.close()
