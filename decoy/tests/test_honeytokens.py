"""Unit tests for honeytoken generation, event parity, and register-before-plant."""

from __future__ import annotations

import importlib
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from decoy.image.build_seed import build_seed
from decoy.injector import (
    HONEYTOKEN_PLACEHOLDER,
    TOKEN_ID_RE,
    DbRowInsertProposal,
    FileArtifactProposal,
    InjectFileResult,
    SeenLedgerEntry,
    build_honeytoken_planted_event,
    evaluate_freeze_state,
    generate_honeytoken_secret,
    generate_token_id,
    plant_db_honeytoken,
    plant_file_honeytoken,
    prepare_api_key_honeytoken_proposal,
    substitute_honeytoken,
)
from decoy.state import (
    DEFAULT_ROOTFS_MANIFEST_PATH,
    WorldStateStore,
    build_world_state_slice,
)
from decoy.universe.context import build_universe_slice

TEST_ADMIN_PASSWORD = "test-admin-bait-pw"
IDENTITY_ID = "id-4a91f20c3b8e1104"
SESSION_ID = "sess-20261204-0001"


class _RecordingPublisher:
    def __init__(
        self,
        call_log: list[str],
        *,
        fail_with: Exception | None = None,
    ) -> None:
        self.call_log = call_log
        self.fail_with = fail_with
        self.events: list[dict[str, Any]] = []

    def publish_event(self, event: Mapping[str, Any]) -> None:
        self.call_log.append("publish_event")
        if self.fail_with is not None:
            raise self.fail_with
        self.events.append(dict(event))


class _RecordingFileInjector:
    def __init__(
        self,
        call_log: list[str],
        *,
        ok: bool = True,
        fail_with: Exception | None = None,
    ) -> None:
        self.call_log = call_log
        self.ok = ok
        self.fail_with = fail_with
        self.injected: list[tuple[str, FileArtifactProposal]] = []

    def inject_file(
        self, container_id: str, proposal: FileArtifactProposal
    ) -> InjectFileResult:
        self.call_log.append("inject_file")
        if self.fail_with is not None:
            raise self.fail_with
        self.injected.append((container_id, proposal))
        return InjectFileResult(ok=self.ok, path=proposal.target_path, mtime_set=True)


class _RecordingDbInserter:
    def __init__(
        self,
        call_log: list[str],
        *,
        result: bool = True,
        fail_with: Exception | None = None,
    ) -> None:
        self.call_log = call_log
        self.result = result
        self.fail_with = fail_with
        self.inserted: list[tuple[str, DbRowInsertProposal]] = []

    def insert_row(self, container_id: str, proposal: DbRowInsertProposal) -> bool:
        self.call_log.append("insert_row")
        if self.fail_with is not None:
            raise self.fail_with
        self.inserted.append((container_id, proposal))
        return self.result


@pytest.fixture(scope="module")
def seed_manifest(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    out_dir = tmp_path_factory.mktemp("honeytoken_seed")
    return build_seed(
        db_path=out_dir / "portal.db",
        sync_status_path=out_dir / "sync_status.json",
        manifest_path=out_dir / "manifest.json",
        admin_password=TEST_ADMIN_PASSWORD,
        gate_path=None,
    )


@pytest.fixture(scope="module")
def universe() -> dict[str, Any]:
    return build_universe_slice()


@pytest.fixture
def world_store(tmp_path: Path, seed_manifest: dict[str, Any]) -> WorldStateStore:
    store = WorldStateStore(tmp_path / "world_state.db")
    store.init_world(
        IDENTITY_ID,
        container_id="decoy-a1b2c3d4",
        login_user="deploy",
        last_sync_at=seed_manifest["last_sync_at"],
        source_host=seed_manifest["source_host"],
        seed_manifest=seed_manifest,
        rootfs_manifest=DEFAULT_ROOTFS_MANIFEST_PATH,
    )
    yield store
    store.close()


def _honeytoken_file_proposal(**overrides: Any) -> FileArtifactProposal:
    base: dict[str, Any] = {
        "target_path": "/home/deploy/.aws/credentials",
        "content": (
            "[default]\n"
            "# nightly backup upload (alex-app01 -> vessara-backups-alex)\n"
            f"aws_access_key_id = {HONEYTOKEN_PLACEHOLDER}\n"
            "aws_secret_access_key = vjASde5KgyNdHocfCBeqfLCd5MhpRRNdMNAdpcL7\n"
            "region = eu-central-1\n"
        ),
        "owner": "deploy",
        "group": "deploy",
        "mode": "0600",
        "mtime": "2026-11-21T08:14:00Z",
        "honeytoken_kind": "aws_key",
        "referenced_entities": ("yadel", "VSP-2026-01", "alex-app01.corp.vessara.com"),
        "artifact_type": "aws_credentials",
    }
    base.update(overrides)
    return FileArtifactProposal(**base)


def test_token_id_regex_and_generation_bounds() -> None:
    tid = generate_token_id(prefix="awskey", nbytes=8, token_hex_fn=lambda n: "a1" * n)
    assert tid == "awskey-a1a1a1a1a1a1a1a1"
    assert TOKEN_ID_RE.match(tid)

    # Length truncation keeps IDs <= 64 chars and valid.
    long_tid = generate_token_id(prefix="ht", nbytes=40)
    assert len(long_tid) == 64
    assert TOKEN_ID_RE.match(long_tid)

    # Valid/invalid TOKEN_ID_RE boundaries.
    assert TOKEN_ID_RE.match("aB1_-9")
    assert TOKEN_ID_RE.match("a" * 64)
    assert not TOKEN_ID_RE.match("short")
    assert not TOKEN_ID_RE.match("a" * 65)
    assert not TOKEN_ID_RE.match("bad/token")
    assert not TOKEN_ID_RE.match("bad token")

    with pytest.raises(ValueError):
        generate_token_id(prefix="bad/prefix")
    with pytest.raises(ValueError):
        generate_token_id(nbytes=2)


def test_synthetic_secret_formats_and_deploy_credential_rejection(
    universe: dict[str, Any],
) -> None:
    aws_pat = re.compile(f"^{universe['patterns']['aws_key']}$")
    api_pat = re.compile(f"^{universe['patterns']['internal_api_key']}$")
    tid = "awskey-1a2b3c4d"

    aws_secret = generate_honeytoken_secret("aws_key", token_id=tid, universe=universe)
    assert aws_pat.match(aws_secret)

    for api_kind in ("internal_api_key", "api_key"):
        api_secret = generate_honeytoken_secret(
            api_kind, token_id=tid, universe=universe
        )
        assert api_pat.match(api_secret)

    cb_secret = generate_honeytoken_secret(
        "callback_url",
        token_id=tid,
        universe=universe,
        callback_base_url="https://cb.vessara-lab.local/",
    )
    assert cb_secret == f"https://cb.vessara-lab.local/t/{tid}"
    with pytest.raises(ValueError, match="callback_base_url"):
        generate_honeytoken_secret("callback_url", token_id=tid, universe=universe)

    ssh_secret = generate_honeytoken_secret("ssh_key", token_id=tid, universe=universe)
    assert ssh_secret.startswith("ssh-ed25519 ")
    assert "alex-app01.corp.vessara.com" in ssh_secret

    db_secret = generate_honeytoken_secret(
        "db_credential", token_id=tid, universe=universe
    )
    assert db_secret.startswith("vsl_")

    env_secret = generate_honeytoken_secret("env_file", token_id=tid, universe=universe)
    assert api_pat.match(env_secret)

    # None of the generated secrets ever contain real provider prefixes or leaks.
    for val in (aws_secret, api_secret, ssh_secret, db_secret, env_secret):
        for bad in ("AKIA", "ghp_", "sk-", "xoxb-", "fake", "decoy", "honeypot"):
            assert bad not in val.lower()
            assert bad not in val

    # deploy_credential is rejected mid-session by default.
    with pytest.raises(ValueError, match="deploy_credential"):
        generate_honeytoken_secret("deploy_credential", token_id=tid, universe=universe)


def test_substitute_honeytoken_single_multiple_and_errors() -> None:
    single = substitute_honeytoken(
        f"key={HONEYTOKEN_PLACEHOLDER}\n", "VSLK7QXM2LDN4VPR8TJC"
    )
    assert single == "key=VSLK7QXM2LDN4VPR8TJC\n"
    assert HONEYTOKEN_PLACEHOLDER not in single

    multi = substitute_honeytoken(
        f"a={HONEYTOKEN_PLACEHOLDER}\nb={HONEYTOKEN_PLACEHOLDER}\n",
        "vsk_live_4m8k2p9r7t1w6y3n5q8x2c4b",
    )
    assert multi.count("vsk_live_4m8k2p9r7t1w6y3n5q8x2c4b") == 2
    assert HONEYTOKEN_PLACEHOLDER not in multi

    with pytest.raises(ValueError, match=re.escape(HONEYTOKEN_PLACEHOLDER)):
        substitute_honeytoken("no placeholder here", "VSLK7QXM2LDN4VPR8TJC")
    with pytest.raises(ValueError, match="non-empty"):
        substitute_honeytoken(f"k={HONEYTOKEN_PLACEHOLDER}", "")
    with pytest.raises(ValueError, match=re.escape(HONEYTOKEN_PLACEHOLDER)):
        substitute_honeytoken(f"k={HONEYTOKEN_PLACEHOLDER}", HONEYTOKEN_PLACEHOLDER)


def test_build_honeytoken_planted_event_schema_parity() -> None:
    event = build_honeytoken_planted_event(
        identity_id=IDENTITY_ID,
        session_id=SESSION_ID,
        token_id="awskey-1a2b3c4d",
        kind="aws_key",
        path="/home/deploy/.aws/credentials",
        ts="2026-12-04T09:15:00+00:00",
    )
    assert set(event.keys()) == {
        "event_id",
        "ts",
        "session_id",
        "identity_id",
        "door",
        "type",
        "payload",
        "schema_version",
    }
    assert event["schema_version"] == "1.0"
    assert event["door"] == "internal"
    assert event["type"] == "honeytoken_planted"
    assert event["ts"] == "2026-12-04T09:15:00Z"
    assert event["session_id"] == SESSION_ID
    assert event["identity_id"] == IDENTITY_ID
    assert event["payload"] == {
        "token_id": "awskey-1a2b3c4d",
        "kind": "aws_key",
        "path": "/home/deploy/.aws/credentials",
    }

    # Invalid token_id, overly long path, naive timestamp, and deploy_credential fail.
    with pytest.raises(ValueError):
        build_honeytoken_planted_event(
            identity_id=IDENTITY_ID,
            session_id=SESSION_ID,
            token_id="bad!",
            kind="aws_key",
            path="/home/deploy/.aws/credentials",
        )
    with pytest.raises(ValueError):
        build_honeytoken_planted_event(
            identity_id=IDENTITY_ID,
            session_id=SESSION_ID,
            token_id="awskey-1a2b3c4d",
            kind="aws_key",
            path="/" + "a" * 500,
        )
    with pytest.raises(ValueError):
        build_honeytoken_planted_event(
            identity_id=IDENTITY_ID,
            session_id=SESSION_ID,
            token_id="awskey-1a2b3c4d",
            kind="aws_key",
            path="/home/deploy/.aws/credentials",
            ts="2026-12-04T09:15:00",
        )

    # Optional parity verification against common.events.Event when available.
    try:
        common_events = importlib.import_module("common.events")
    except ModuleNotFoundError:
        pytest.skip("common.events not installed in isolated env")
    validated = common_events.Event.model_validate(event)
    assert validated.door.value == "internal"
    assert validated.type.value == "honeytoken_planted"
    assert validated.payload["token_id"] == "awskey-1a2b3c4d"


def test_plant_file_honeytoken_register_before_plant_and_world_state(
    world_store: WorldStateStore,
    universe: dict[str, Any],
) -> None:
    call_log: list[str] = []
    publisher = _RecordingPublisher(call_log)
    injector = _RecordingFileInjector(call_log)

    res = plant_file_honeytoken(
        _honeytoken_file_proposal(),
        identity_id=IDENTITY_ID,
        session_id=SESSION_ID,
        world_state=world_store,
        universe=universe,
        freeze_state=evaluate_freeze_state([]),
        event_publisher=publisher,
        file_injector=injector,
        token_id="awskey-99887766",
        secret="VSLK7QXM2LDN4VPR8TJC",
    )

    assert res.ok is True
    assert res.registered is True
    assert res.planted is True
    assert res.world_state_recorded is True
    assert res.token_id == "awskey-99887766"
    assert res.kind == "aws_key"
    assert res.target_path == "/home/deploy/.aws/credentials"
    assert res.validation_issues == ()
    assert res.error is None

    # Strict register-before-plant ordering.
    assert call_log == ["publish_event", "inject_file"]
    assert len(publisher.events) == 1
    assert publisher.events[0]["payload"]["token_id"] == "awskey-99887766"

    # Injected file contains the synthetic secret, zero placeholder, and zero token_id.
    assert len(injector.injected) == 1
    cid, planted_proposal = injector.injected[0]
    assert cid == "decoy-a1b2c3d4"
    assert planted_proposal.honeytoken_kind is None
    assert "VSLK7QXM2LDN4VPR8TJC" in planted_proposal.content
    assert HONEYTOKEN_PLACEHOLDER not in planted_proposal.content
    assert "awskey-99887766" not in planted_proposal.content

    # World State records both world_files and outside-the-cage world_honeytokens.
    assert world_store.path_exists(IDENTITY_ID, "/home/deploy/.aws/credentials")
    tokens = world_store.list_honeytokens(IDENTITY_ID)
    assert len(tokens) == 1
    assert tokens[0]["token_id"] == "awskey-99887766"
    assert tokens[0]["target_path"] == "/home/deploy/.aws/credentials"

    # Prompt context slice never exposes token_id or secret.
    ws_slice = build_world_state_slice(world_store, IDENTITY_ID)
    serialized = json.dumps(ws_slice)
    assert "awskey-99887766" not in serialized
    assert "VSLK7QXM2LDN4VPR8TJC" not in serialized


def test_plant_file_honeytoken_aborts_on_validation_publish_and_inject_failures(
    world_store: WorldStateStore,
    universe: dict[str, Any],
) -> None:
    # 1. Validation failure (frozen path) -> zero publish, zero inject, zero World State.
    call_log_1: list[str] = []
    freeze = evaluate_freeze_state(
        [
            SeenLedgerEntry(
                kind="ssh_read",
                path="~/.aws/credentials",
                abs_path=None,
            )
        ],
        login_user="deploy",
    )
    res_val = plant_file_honeytoken(
        _honeytoken_file_proposal(),
        identity_id=IDENTITY_ID,
        session_id=SESSION_ID,
        world_state=world_store,
        universe=universe,
        freeze_state=freeze,
        event_publisher=_RecordingPublisher(call_log_1),
        file_injector=_RecordingFileInjector(call_log_1),
    )
    assert res_val.ok is False
    assert res_val.registered is False
    assert res_val.planted is False
    assert res_val.world_state_recorded is False
    assert any(i.code == "path_frozen" for i in res_val.validation_issues)
    assert call_log_1 == []
    assert not world_store.path_exists(IDENTITY_ID, "/home/deploy/.aws/credentials")

    # 2. Publish failure -> abort before inject_file, zero World State writes.
    call_log_2: list[str] = []
    res_pub = plant_file_honeytoken(
        _honeytoken_file_proposal(),
        identity_id=IDENTITY_ID,
        session_id=SESSION_ID,
        world_state=world_store,
        universe=universe,
        freeze_state=evaluate_freeze_state([]),
        event_publisher=_RecordingPublisher(
            call_log_2, fail_with=RuntimeError("redis unavailable")
        ),
        file_injector=_RecordingFileInjector(call_log_2),
        token_id="awskey-pubfail1",
    )
    assert res_pub.ok is False
    assert res_pub.registered is False
    assert res_pub.planted is False
    assert res_pub.world_state_recorded is False
    assert call_log_2 == ["publish_event"]
    assert not world_store.path_exists(IDENTITY_ID, "/home/deploy/.aws/credentials")
    assert world_store.list_honeytokens(IDENTITY_ID) == []

    # 3. Injection failure -> registered=True, planted=False, zero World State writes.
    call_log_3: list[str] = []
    res_inj = plant_file_honeytoken(
        _honeytoken_file_proposal(),
        identity_id=IDENTITY_ID,
        session_id=SESSION_ID,
        world_state=world_store,
        universe=universe,
        freeze_state=evaluate_freeze_state([]),
        event_publisher=_RecordingPublisher(call_log_3),
        file_injector=_RecordingFileInjector(
            call_log_3, fail_with=OSError("controller timeout")
        ),
        token_id="awskey-injfail1",
    )
    assert res_inj.ok is False
    assert res_inj.registered is True
    assert res_inj.planted is False
    assert res_inj.world_state_recorded is False
    assert call_log_3 == ["publish_event", "inject_file"]
    assert not world_store.path_exists(IDENTITY_ID, "/home/deploy/.aws/credentials")
    assert world_store.list_honeytokens(IDENTITY_ID) == []

    # 4. deploy_credential rejected mid-session before publishing.
    call_log_4: list[str] = []
    res_dep = plant_file_honeytoken(
        _honeytoken_file_proposal(honeytoken_kind="deploy_credential"),
        identity_id=IDENTITY_ID,
        session_id=SESSION_ID,
        world_state=world_store,
        universe=universe,
        freeze_state=evaluate_freeze_state([]),
        event_publisher=_RecordingPublisher(call_log_4),
        file_injector=_RecordingFileInjector(call_log_4),
    )
    assert res_dep.ok is False
    assert res_dep.registered is False
    assert call_log_4 == []

    # 5. Pre-existing token_id collides before publish_event ([M-4]).
    world_store.record_honeytoken(
        IDENTITY_ID,
        token_id="awskey-dup00001",
        kind="aws_key",
        target_path="/tmp/other_token.txt",
    )
    call_log_5: list[str] = []
    res_dup = plant_file_honeytoken(
        _honeytoken_file_proposal(),
        identity_id=IDENTITY_ID,
        session_id=SESSION_ID,
        world_state=world_store,
        universe=universe,
        freeze_state=evaluate_freeze_state([]),
        event_publisher=_RecordingPublisher(call_log_5),
        file_injector=_RecordingFileInjector(call_log_5),
        token_id="awskey-dup00001",
    )
    assert res_dup.ok is False
    assert res_dup.registered is False
    assert res_dup.planted is False
    assert any(i.code == "token_id_exists" for i in res_dup.validation_issues)
    assert call_log_5 == []


def test_db_api_key_honeytoken_prepare_register_and_plant(
    world_store: WorldStateStore,
    universe: dict[str, Any],
) -> None:
    token_id = "apikey-11223344"
    secret = generate_honeytoken_secret(
        "internal_api_key", token_id=token_id, universe=universe
    )
    proposal = prepare_api_key_honeytoken_proposal(
        world_state=world_store,
        identity_id=IDENTITY_ID,
        token_id=token_id,
        secret=secret,
        label="customs_bridge_ro",
        owner_actor="yadel",
        created_at="2026-12-03T06:00:00Z",
        source_ip="10.20.4.12",
        universe=universe,
        expires_at="2027-06-01",
        scopes=("read:customs", "read:orders"),
    )

    # Exact schema.sql columns only, zero token_id or bookkeeping columns in row.
    assert set(proposal.row.keys()) == {
        "id",
        "label",
        "service",
        "key_value",
        "owner_user_id",
        "scope",
        "created_at",
        "last_used_at",
        "is_revoked",
    }
    assert proposal.pk_int == 6
    assert proposal.row["scope"] == "read:customs,read:orders"
    assert token_id not in json.dumps(proposal.row)
    assert proposal.audit_log is not None
    assert proposal.audit_log.action == "api_key_created"

    # Happy path with default db:// event_path.
    call_log: list[str] = []
    publisher = _RecordingPublisher(call_log)
    db_inserter = _RecordingDbInserter(call_log)

    res = plant_db_honeytoken(
        proposal,
        identity_id=IDENTITY_ID,
        session_id=SESSION_ID,
        token_id=token_id,
        kind="internal_api_key",
        world_state=world_store,
        universe=universe,
        freeze_state=evaluate_freeze_state([]),
        event_publisher=publisher,
        db_inserter=db_inserter,
    )
    assert res.ok is True
    assert res.registered is True
    assert res.planted is True
    assert res.world_state_recorded is True
    assert call_log == ["publish_event", "insert_row"]
    assert publisher.events[0]["payload"]["path"] == "db://portal.db/api_keys"
    assert world_store.pk_exists(IDENTITY_ID, "api_keys", 6)
    assert world_store.unique_key_exists(IDENTITY_ID, "api_keys", "customs_bridge_ro")
    assert world_store.get_max_pk(IDENTITY_ID, "audit_log") == 301
    assert len(world_store.list_honeytokens(IDENTITY_ID)) == 1

    # Second DB honeytoken with event_path="/admin" (for alerts.py GET /admin matching).
    token_id_2 = "apikey-55667788"
    secret_2 = generate_honeytoken_secret(
        "aws_key", token_id=token_id_2, universe=universe
    )
    proposal_2 = prepare_api_key_honeytoken_proposal(
        world_state=world_store,
        identity_id=IDENTITY_ID,
        token_id=token_id_2,
        secret=secret_2,
        label="s3_archive_ro",
        owner_actor="yadel",
        created_at="2026-12-03T06:00:00Z",
        source_ip="172.16.8.4",
        universe=universe,
    )
    assert proposal_2.pk_int == 7
    assert proposal_2.row["service"] == "s3_backups"

    call_log_2: list[str] = []
    pub_2 = _RecordingPublisher(call_log_2)
    res_2 = plant_db_honeytoken(
        proposal_2,
        identity_id=IDENTITY_ID,
        session_id=SESSION_ID,
        token_id=token_id_2,
        kind="aws_key",
        event_path="/admin",
        world_state=world_store,
        universe=universe,
        freeze_state=evaluate_freeze_state([]),
        event_publisher=pub_2,
        db_inserter=_RecordingDbInserter(call_log_2),
    )
    assert res_2.ok is True
    assert pub_2.events[0]["payload"]["path"] == "/admin"
    assert world_store.pk_exists(IDENTITY_ID, "api_keys", 7)

    # DB honeytoken fails before publishing when /admin already froze api_keys/audit_log.
    proposal_3 = prepare_api_key_honeytoken_proposal(
        world_state=world_store,
        identity_id=IDENTITY_ID,
        token_id="apikey-frozen01",
        secret=generate_honeytoken_secret(
            "api_key", token_id="apikey-frozen01", universe=universe
        ),
        label="frozen_key_test",
        owner_actor="yadel",
        created_at="2026-12-03T06:00:00Z",
        source_ip="192.168.1.9",
        universe=universe,
    )
    call_log_3: list[str] = []
    admin_freeze = evaluate_freeze_state(
        [SeenLedgerEntry(kind="web_page", method="GET", path="/admin", status_code=200)]
    )
    res_3 = plant_db_honeytoken(
        proposal_3,
        identity_id=IDENTITY_ID,
        session_id=SESSION_ID,
        token_id="apikey-frozen01",
        kind="api_key",
        world_state=world_store,
        universe=universe,
        freeze_state=admin_freeze,
        event_publisher=_RecordingPublisher(call_log_3),
        db_inserter=_RecordingDbInserter(call_log_3),
    )
    assert res_3.ok is False
    assert res_3.registered is False
    assert res_3.planted is False
    assert call_log_3 == []
    assert not world_store.pk_exists(IDENTITY_ID, "api_keys", 8)

    # Duplicate token_id on DB honeytoken aborts before publish_event ([M-4]).
    call_log_4: list[str] = []
    res_dup_db = plant_db_honeytoken(
        proposal_3,
        identity_id=IDENTITY_ID,
        session_id=SESSION_ID,
        token_id=token_id,
        kind="api_key",
        world_state=world_store,
        universe=universe,
        freeze_state=evaluate_freeze_state([]),
        event_publisher=_RecordingPublisher(call_log_4),
        db_inserter=_RecordingDbInserter(call_log_4),
    )
    assert res_dup_db.ok is False
    assert res_dup_db.registered is False
    assert any(i.code == "token_id_exists" for i in res_dup_db.validation_issues)
    assert call_log_4 == []
