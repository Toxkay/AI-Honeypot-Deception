"""Task 4 tests for IncusBackend: credentials in POST /allocate."""

import json
import logging

import pytest

from app import events
from app.backends import incus_backend as ib
from app.errors import BackendError
from app.main import create_app
from app.models import Credential
from common.events import Event, EventType

from .test_incus_sync_status import SyncFakeIncus

WARM_CID = "decoy-aaaaaaaa"


class CredFakeIncus(SyncFakeIncus):
    def __init__(self):
        super().__init__()
        self.chpasswd_calls: list[tuple[tuple[str, ...], str | None]] = []
        self.fail_chpasswd = False

    def __call__(self, *args, timeout=30, stdin=None):
        if "chpasswd" in args:
            self.chpasswd_calls.append((args, stdin))
            if self.fail_chpasswd:
                raise ib.IncusError("chpasswd failed")
            return ""
        return super().__call__(*args, timeout=timeout)


@pytest.fixture
def env(monkeypatch, tmp_path):
    fake = CredFakeIncus()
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


def test_allocate_sets_credentials_via_chpasswd_stdin_and_redacts(env, caplog):
    b, fake, sent = env
    secret = "VessaraGenPw42!"
    with caplog.at_level(logging.DEBUG):
        resp = b.allocate(
            "id-cred-1",
            credentials=[Credential(username="deploy", password=secret)],
        )

    assert resp.reused is False
    assert resp.container_id == WARM_CID
    assert len(fake.chpasswd_calls) == 1
    args, stdin = fake.chpasswd_calls[0]
    assert args == ("exec", "-T", WARM_CID, "--", "chpasswd")
    assert stdin == f"deploy:{secret}\n"
    assert secret not in " ".join(args)
    assert secret not in caplog.text
    for raw in sent:
        assert secret not in raw


def test_allocate_without_credentials_does_not_call_chpasswd(env):
    b, fake, _ = env
    resp = b.allocate("id-bait-1")
    assert resp.reused is False
    assert fake.chpasswd_calls == []


def test_reused_allocate_ignores_credentials(env):
    b, fake, _ = env
    first = b.allocate(
        "id-cred-reuse",
        credentials=[Credential(username="deploy", password="FirstPassword1!")],
    )
    assert first.reused is False
    assert len(fake.chpasswd_calls) == 1

    second = b.allocate(
        "id-cred-reuse",
        credentials=[Credential(username="deploy", password="SecondPassword2!")],
    )
    assert second.reused is True
    assert second.container_id == first.container_id
    assert len(fake.chpasswd_calls) == 1  # untouched


def test_chpasswd_failure_fails_closed_and_redacts_password(env, caplog):
    b, fake, sent = env
    fake.fail_chpasswd = True
    secret = "NeverLeakThisPw99!"

    with caplog.at_level(logging.DEBUG):
        with pytest.raises(BackendError) as exc:
            b.allocate(
                "id-cred-fail",
                credentials=[Credential(username="deploy", password=secret)],
            )

    assert exc.value.code == "allocate_failed"
    assert secret not in exc.value.message
    assert WARM_CID in fake.deleted
    assert secret not in caplog.text

    errs = [
        e
        for raw in sent
        if (e := Event.model_validate_json(raw)).type == EventType.CONTAINER_ERROR
    ]
    assert len(errs) == 1
    assert errs[0].payload["operation"] == "credentials"
    assert errs[0].payload["container_id"] == WARM_CID
    assert errs[0].identity_id == "id-cred-fail"
    for raw in sent:
        assert secret not in raw


def test_openapi_contains_no_real_bait_passwords(env):
    b, _, _ = env
    schema = json.dumps(create_app(b).openapi())
    for bait in ("admin123", "deploy2024"):
        assert bait not in schema
