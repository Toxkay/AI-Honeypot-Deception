"""Unit tests for Brain v0.2 / Controller adapters and pre-injection validators."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

import pytest

from decoy.image.build_seed import build_seed
from decoy.injector import (
    AuditLogProposal,
    DbRowInsertProposal,
    FileArtifactProposal,
    SeenLedgerEntry,
    build_controller_inject_payload,
    evaluate_freeze_state,
    parse_brain_v02_artifact,
    validate_db_row_proposal,
    validate_file_proposal,
)
from decoy.state import DEFAULT_ROOTFS_MANIFEST_PATH, WorldStateStore
from decoy.universe.context import build_universe_slice

TEST_ADMIN_PASSWORD = "test-admin-bait-pw"
IDENTITY_ID = "id-4a91f20c3b8e1104"


@pytest.fixture(scope="module")
def seed_manifest(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    out_dir = tmp_path_factory.mktemp("validator_seed")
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


def _valid_file_proposal(**overrides: Any) -> FileArtifactProposal:
    base: dict[str, Any] = {
        "target_path": "/home/deploy/.aws/credentials",
        "content": (
            "[default]\n"
            "# nightly backup upload (alex-app01 -> vessara-backups-alex)\n"
            "aws_access_key_id = VSLK7QXM2LDN4VPR8TJC\n"
            "aws_secret_access_key = vjASde5KgyNdHocfCBeqfLCd5MhpRRNdMNAdpcL7\n"
            "region = eu-central-1\n"
        ),
        "owner": "deploy",
        "group": "deploy",
        "mode": "0600",
        "mtime": "2026-11-21T08:14:00Z",
        "honeytoken_kind": None,
        "referenced_entities": ("yadel", "VSP-2026-01", "alex-app01.corp.vessara.com"),
        "referenced_dates": ("2026-01-19",),
        "artifact_type": "aws_credentials",
    }
    base.update(overrides)
    return FileArtifactProposal(**base)


def _valid_order_proposal(
    world_store: WorldStateStore, **overrides: Any
) -> DbRowInsertProposal:
    next_pk = world_store.get_max_pk(IDENTITY_ID, "orders") + 1
    row: dict[str, Any] = {
        "id": next_pk,
        "ref": "VSL2612-9001",
        "customer_id": 1,
        "created_by": 3,
        "origin_port": "Alexandria",
        "destination_port": "Trieste",
        "container_type": "40HC",
        "container_count": 2,
        "cargo_description": "Dyed cotton fabric rolls",
        "status": "in_transit",
        "booked_at": "2026-12-03T06:00:00Z",
        "eta_at": "2026-12-12T10:00:00Z",
        "delivered_at": None,
    }
    audit = AuditLogProposal(
        actor="hsherif",
        action="order_view",
        target="order:VSL2612-9001",
        source_ip="10.20.4.15",
        ts="2026-12-03T06:00:00Z",
        details="Synced booking record",
    )
    base: dict[str, Any] = {
        "table_name": "orders",
        "pk_int": next_pk,
        "row": row,
        "audit_log": audit,
        "unique_key": "VSL2612-9001",
        "fk_refs": {"customer_id": 1, "created_by": 3},
        "record_ts": "2026-12-03T06:00:00Z",
    }
    base.update(overrides)
    return DbRowInsertProposal(**base)


def test_brain_v02_adapter_and_controller_payload_parity(
    world_store: WorldStateStore,
    universe: dict[str, Any],
) -> None:
    # Exact PR #24 GeneratedArtifact payload shape.
    brain_payload = {
        "schema_version": "0.2",
        "artifact_type": "aws_credentials",
        "target_path": "/home/deploy/.aws/credentials",
        "content": (
            "[default]\n"
            "# nightly backup upload (alex-app01 -> vessara-backups-alex)\n"
            "aws_access_key_id = {{HONEYTOKEN}}\n"
            "region = eu-central-1\n"
        ),
        "honeytoken_kind": "aws_key",
        "owner": "deploy",
        "group": "deploy",
        "mode": "0600",
        "mtime": "2026-11-21T08:14:00+00:00",
        "referenced_entities": {
            "staff_usernames": ["yadel"],
            "customer_codes": ["CUS-0001"],
            "project_codes": ["VSP-2026-01"],
            "hosts": ["alex-app01.corp.vessara.com"],
        },
    }
    proposal = parse_brain_v02_artifact(brain_payload, rationale="credential hunter")
    assert proposal.target_path == "/home/deploy/.aws/credentials"
    assert proposal.mtime == "2026-11-21T08:14:00Z"
    assert proposal.honeytoken_kind == "aws_key"
    assert proposal.referenced_entities == (
        "yadel",
        "CUS-0001",
        "VSP-2026-01",
        "alex-app01.corp.vessara.com",
    )

    result = validate_file_proposal(
        proposal,
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
    )
    assert result.ok is True
    assert result.issues == ()

    inject_body = build_controller_inject_payload(proposal)
    assert set(inject_body.keys()) == {
        "path",
        "content_b64",
        "mode",
        "owner",
        "group",
        "mtime",
    }
    assert inject_body["path"] == "/home/deploy/.aws/credentials"
    assert (
        base64.b64decode(inject_body["content_b64"]).decode("utf-8") == proposal.content
    )
    assert inject_body["mode"] == "0600"
    assert inject_body["owner"] == "deploy"
    assert inject_body["group"] == "deploy"
    assert inject_body["mtime"] == "2026-11-21T08:14:00Z"

    # Optional fields omitted -> adapter infers safe defaults from path & artifact_type.
    minimal = parse_brain_v02_artifact(
        {
            "artifact_type": "ops_script",
            "target_path": "/home/yadel/check_mirror.sh",
            "content": "#!/usr/bin/env bash\necho ok\n",
        }
    )
    assert minimal.owner == "yadel"
    assert minimal.group == "yadel"
    assert minimal.mode == "0750"

    # Adapter rejects unknown fields and unsupported schema_version.
    with pytest.raises(ValueError, match="unknown GeneratedArtifact fields"):
        parse_brain_v02_artifact({**brain_payload, "extra_field": 1})
    with pytest.raises(ValueError, match="schema_version"):
        parse_brain_v02_artifact({**brain_payload, "schema_version": "0.1"})


def test_file_validator_happy_paths_and_allowed_urls(
    world_store: WorldStateStore,
    universe: dict[str, Any],
) -> None:
    res = validate_file_proposal(
        _valid_file_proposal(),
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
    )
    assert res.ok is True

    # Neutral /opt/portal/data/portal.db filename is allowed ([C-1]),
    # and real seeded inline invoice/order codes pass ([M-1]).
    seeded_order_ref = world_store.list_db_rows(IDENTITY_ID, "orders", limit=1)[0][
        "unique_key"
    ]
    seeded_inv_no = world_store.list_db_rows(IDENTITY_ID, "invoices", limit=1)[0][
        "unique_key"
    ]
    portal_db_ref = _valid_file_proposal(
        target_path="/opt/backups/portal.env.bak",
        content=(
            f"# Reviewed {seeded_order_ref} / {seeded_inv_no} on 2026-11-20\n"
            "HOST=alex-app01.corp.vessara.com\n"
            "PORTAL_DB_PATH=/opt/portal/data/portal.db\n"
            "SYNC_STATUS_PATH=/opt/portal/data/sync_status.json\n"
        ),
    )
    assert (
        validate_file_proposal(
            portal_db_ref,
            world_state=world_store,
            identity_id=IDENTITY_ID,
            universe=universe,
        ).ok
        is True
    )

    # Internal vessara.com URL and explicitly configured callback URL are allowed.
    cb_proposal = _valid_file_proposal(
        target_path="/opt/backups/notify.conf",
        content=(
            "PORTAL_URL=https://portal.vessara.com/status\n"
            "WEBHOOK=https://cb.vessara-lab.local/t/awskey-1a2b3c4d\n"
            "API_KEY={{HONEYTOKEN}}\n"
        ),
        honeytoken_kind="internal_api_key",
    )
    res_cb = validate_file_proposal(
        cb_proposal,
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
        allowed_callback_base_url="https://cb.vessara-lab.local/t",
    )
    assert res_cb.ok is True


@pytest.mark.parametrize(
    ("bad_path", "expected_code"),
    [
        ("home/deploy/file.txt", "path_invalid"),
        ("/home/deploy/bad\x00name", "path_invalid"),
        ("/home/deploy/../etc/passwd", "path_invalid"),
        ("/home/deploy/./file.txt", "path_invalid"),
        ("/home//deploy/file.txt", "path_invalid"),
        ("/home/deploy/dir/", "path_invalid"),
        ("/home", "path_invalid"),
        ("/etc/shadow", "path_invalid"),
        ("/home/deploy/.ssh/authorized_keys", "path_forbidden"),
    ],
)
def test_file_validator_path_rejections(
    world_store: WorldStateStore,
    universe: dict[str, Any],
    bad_path: str,
    expected_code: str,
) -> None:
    res = validate_file_proposal(
        _valid_file_proposal(target_path=bad_path),
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
    )
    assert res.ok is False
    assert any(i.code == expected_code for i in res.issues)


def test_file_validator_accounts_modes_size_mtime_collisions_and_freeze(
    world_store: WorldStateStore,
    universe: dict[str, Any],
) -> None:
    # Invalid owner/group + special-bit modes cleanly report unsafe_mode ([L-5]).
    res = validate_file_proposal(
        _valid_file_proposal(owner="attacker", group="wheel", mode="4755"),
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
    )
    codes = {i.code for i in res.issues}
    assert {"invalid_owner", "invalid_group", "unsafe_mode"} <= codes

    for special_mode in ("4755", "2755", "1777"):
        r_mode = validate_file_proposal(
            _valid_file_proposal(mode=special_mode),
            world_state=world_store,
            identity_id=IDENTITY_ID,
            universe=universe,
        )
        assert any(i.code == "unsafe_mode" for i in r_mode.issues)

    r_bad_mode = validate_file_proposal(
        _valid_file_proposal(mode="notmode"),
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
    )
    assert any(i.code == "invalid_mode" for i in r_bad_mode.issues)

    # Embedded NUL byte in content is rejected ([L-5]).
    r_nul = validate_file_proposal(
        _valid_file_proposal(content="line1\x00line2\n"),
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
    )
    assert any(i.code == "null_byte_in_content" for i in r_nul.issues)

    # > 5 MiB content rejected.
    huge = _valid_file_proposal(content="A" * (5 * 1024 * 1024 + 1))
    res_huge = validate_file_proposal(
        huge, world_state=world_store, identity_id=IDENTITY_ID, universe=universe
    )
    assert any(i.code == "content_too_large" for i in res_huge.issues)

    # Naive mtime, before founded, after last_sync_at, and predating referenced_dates.
    for bad_mtime, ref_dates, expected in (
        ("2026-11-21T08:14:00", (), "invalid_mtime"),
        ("2015-01-01T00:00:00Z", (), "mtime_before_founded"),
        ("2026-12-03T06:00:01Z", (), "mtime_after_last_sync"),
        ("2026-10-01T00:00:00Z", ("2026-11-15",), "mtime_predates_referenced_date"),
    ):
        r = validate_file_proposal(
            _valid_file_proposal(mtime=bad_mtime, referenced_dates=ref_dates),
            world_state=world_store,
            identity_id=IDENTITY_ID,
            universe=universe,
        )
        assert any(i.code == expected for i in r.issues), (
            f"expected {expected}, got {r.issues}"
        )

    # Baseline path_exists collision.
    res_collision = validate_file_proposal(
        _valid_file_proposal(target_path="/home/deploy/HANDOVER.txt"),
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
    )
    assert any(i.code == "path_exists" for i in res_collision.issues)

    # Freeze check blocks seen file & listed dir.
    freeze = evaluate_freeze_state(
        [
            SeenLedgerEntry(
                kind="ssh_listed",
                path="/home/deploy/.aws",
                abs_path="/home/deploy/.aws",
            ),
        ],
        login_user="deploy",
    )
    res_frozen = validate_file_proposal(
        _valid_file_proposal(),
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
        freeze_state=freeze,
    )
    assert any(i.code == "path_frozen" for i in res_frozen.issues)


def test_file_validator_hygiene_leaks_placeholders_and_entities(
    world_store: WorldStateStore,
    universe: dict[str, Any],
) -> None:
    cases = [
        # Honeytoken placeholder & kind hygiene
        (
            _valid_file_proposal(
                honeytoken_kind="aws_key", content="key = VSLK1234567890ABCDEF\n"
            ),
            "missing_honeytoken_placeholder",
        ),
        (
            _valid_file_proposal(
                honeytoken_kind=None, content="key = {{HONEYTOKEN}}\n"
            ),
            "stray_honeytoken_placeholder",
        ),
        (
            _valid_file_proposal(
                honeytoken_kind="deploy_credential", content="pass = {{HONEYTOKEN}}\n"
            ),
            "unsupported_honeytoken_kind",
        ),
        # Real provider prefixes
        (
            _valid_file_proposal(content="AWS_KEY=AKIAIOSFODNN7EXAMPLE\n"),
            "real_provider_prefix",
        ),
        (
            _valid_file_proposal(content="TOKEN=ghp_1234567890abcdef\n"),
            "real_provider_prefix",
        ),
        (
            _valid_file_proposal(content="OPENAI=sk-proj-abcdef123456\n"),
            "real_provider_prefix",
        ),
        (
            _valid_file_proposal(content="SLACK=xoxb-12345-67890\n"),
            "real_provider_prefix",
        ),
        # Self-revealing terms
        (_valid_file_proposal(content="# This is a fake key\n"), "self_revealing_term"),
        (_valid_file_proposal(content="# honeypot test note\n"), "self_revealing_term"),
        (_valid_file_proposal(content="# canary token\n"), "self_revealing_term"),
        (_valid_file_proposal(content="# decoy note\n"), "self_revealing_term"),
        (_valid_file_proposal(content="# placeholder value\n"), "self_revealing_term"),
        # Host-side ID leakage
        (_valid_file_proposal(content="container=decoy-a1b2c3d4\n"), "host_id_leak"),
        (
            _valid_file_proposal(content="attacker=id-4a91f20c3b8e1104\n"),
            "host_id_leak",
        ),
        # Local DB engine & primary DB contradictions ([C-1])
        (_valid_file_proposal(content="run sqlite3 on the mirror\n"), "db_engine_leak"),
        (
            _valid_file_proposal(content="path=/opt/portal/data/portal.sqlite\n"),
            "db_engine_leak",
        ),
        (
            _valid_file_proposal(
                content="The portal database on alex-app01 runs PostgreSQL 15.\n"
            ),
            "local_db_engine_leak",
        ),
        (
            _valid_file_proposal(
                content="alex-app01 is the primary ERP database host for Vessara.\n"
            ),
            "local_primary_db_contradiction",
        ),
        # Inline entity & date scanning ([M-1])
        (
            _valid_file_proposal(content="Review CUS-9999 export\n"),
            "unknown_inline_entity",
        ),
        (
            _valid_file_proposal(content="Project VSP-2026-99 kickoff\n"),
            "unknown_inline_entity",
        ),
        (
            _valid_file_proposal(content="Invoice INV-2026-9999 overdue\n"),
            "unknown_inline_entity",
        ),
        (
            _valid_file_proposal(content="Booking VSL2611-9999 delayed\n"),
            "unknown_inline_entity",
        ),
        (
            _valid_file_proposal(content="Host rogue-db99.corp.vessara.com down\n"),
            "unknown_inline_entity",
        ),
        (
            _valid_file_proposal(content="Legacy record from 2012-05-01\n"),
            "inline_date_before_founded",
        ),
        (
            _valid_file_proposal(content="Future report dated 2026-12-25\n"),
            "inline_date_after_last_sync",
        ),
        (
            _valid_file_proposal(
                content="Updated on 2026-12-01\n", mtime="2026-11-21T08:14:00Z"
            ),
            "mtime_predates_inline_date",
        ),
        # External URL forbidden
        (
            _valid_file_proposal(content="upload to https://evil.example.org/drop\n"),
            "external_url_forbidden",
        ),
        # Unknown entity reference
        (
            _valid_file_proposal(referenced_entities=("ghost_user",)),
            "unknown_entity_reference",
        ),
        (
            _valid_file_proposal(
                referenced_entities={
                    "staff_usernames": ["yadel"],
                    "customer_codes": ["CUS-9999"],
                }
            ),
            "unknown_entity_reference",
        ),
    ]
    for proposal, expected_code in cases:
        res = validate_file_proposal(
            proposal,
            world_state=world_store,
            identity_id=IDENTITY_ID,
            universe=universe,
        )
        assert res.ok is False, (
            f"expected failure {expected_code} for {proposal.content!r}"
        )
        assert any(i.code == expected_code for i in res.issues), (
            f"expected {expected_code}, got {[i.code for i in res.issues]}"
        )


def test_db_row_validator_happy_paths(
    world_store: WorldStateStore,
    universe: dict[str, Any],
) -> None:
    # 1. Valid order insert.
    order_res = validate_db_row_proposal(
        _valid_order_proposal(world_store),
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
    )
    assert order_res.ok is True

    # 2. Valid invoice insert with integer minor units.
    inv_pk = world_store.get_max_pk(IDENTITY_ID, "invoices") + 1
    inv_proposal = DbRowInsertProposal(
        table_name="invoices",
        pk_int=inv_pk,
        row={
            "id": inv_pk,
            "invoice_no": "INV-2026-9001",
            "order_id": 1,
            "amount_minor": 1845000,
            "currency": "USD",
            "status": "issued",
            "issued_at": "2026-12-03T06:00:00Z",
            "due_at": "2026-12-31T12:00:00Z",
            "paid_at": None,
        },
        audit_log=AuditLogProposal(
            actor="sezzat",
            action="invoice_export",
            target="invoice:INV-2026-9001",
            source_ip="192.168.10.22",
            ts="2026-12-03T06:00:00Z",
        ),
        unique_key="INV-2026-9001",
        fk_refs={"order_id": 1},
        record_ts="2026-12-03T06:00:00Z",
    )
    inv_res = validate_db_row_proposal(
        inv_proposal,
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
    )
    assert inv_res.ok is True

    # 3. Valid api_keys insert when via_honeytoken=True.
    key_pk = world_store.get_max_pk(IDENTITY_ID, "api_keys") + 1
    key_proposal = DbRowInsertProposal(
        table_name="api_keys",
        pk_int=key_pk,
        row={
            "id": key_pk,
            "label": "customs_sync_ro",
            "service": "customs_efile",
            "key_value": "{{HONEYTOKEN}}",
            "owner_user_id": 2,
            "scope": "read:customs",
            "created_at": "2026-12-03T06:00:00Z",
            "last_used_at": None,
            "is_revoked": 0,
        },
        audit_log=AuditLogProposal(
            actor="yadel",
            action="api_key_created",
            target="api_key:customs_sync_ro",
            source_ip="172.16.4.10",
            ts="2026-12-03T06:00:00Z",
        ),
        unique_key="customs_sync_ro",
        fk_refs={"owner_user_id": 2},
        record_ts="2026-12-03T06:00:00Z",
    )
    key_res = validate_db_row_proposal(
        key_proposal,
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
        via_honeytoken=True,
    )
    assert key_res.ok is True


def test_db_row_validator_rejections_and_freeze_enforcement(
    world_store: WorldStateStore,
    universe: dict[str, Any],
) -> None:
    # 1. users table unconditionally forbidden.
    users_res = validate_db_row_proposal(
        DbRowInsertProposal(
            table_name="users",
            pk_int=14,
            row={"username": "evil"},
            audit_log=None,
        ),
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
    )
    assert any(i.code == "table_forbidden" for i in users_res.issues)

    # 2. api_keys forbidden unless via_honeytoken=True.
    key_pk = world_store.get_max_pk(IDENTITY_ID, "api_keys") + 1
    key_no_ht = validate_db_row_proposal(
        DbRowInsertProposal(
            table_name="api_keys",
            pk_int=key_pk,
            row={
                "id": key_pk,
                "label": "rogue_key",
                "service": "s3_backups",
                "key_value": "VSLK7QXM2LDN4VPR8TJC",
                "owner_user_id": 2,
                "scope": "read",
                "created_at": "2026-11-30T10:00:00Z",
            },
            audit_log=AuditLogProposal(
                actor="yadel",
                action="api_key_created",
                target="api_key:rogue_key",
                source_ip="10.0.1.5",
                ts="2026-11-30T10:00:00Z",
            ),
        ),
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
        via_honeytoken=False,
    )
    assert any(i.code == "api_keys_requires_honeytoken" for i in key_no_ht.issues)

    # 3. Missing audit_log, non-ascending PK, bad FK, bookkeeping column, bad vocabulary.
    bad_order = _valid_order_proposal(
        world_store,
        pk_int=1,
        audit_log=None,
    )
    bad_row = dict(bad_order.row)
    bad_row["id"] = 1
    bad_row["customer_id"] = 99999
    bad_row["status"] = "teleported"
    bad_row["token_id"] = "tok-leak"
    bad_row["booked_at"] = "2026-12-10T00:00:00Z"
    bad_order = DbRowInsertProposal(
        table_name="orders",
        pk_int=1,
        row=bad_row,
        audit_log=None,
        unique_key="VSL2612-9001",
    )
    bad_res = validate_db_row_proposal(
        bad_order,
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
    )
    bad_codes = {i.code for i in bad_res.issues}
    assert {
        "pk_not_ascending",
        "bookkeeping_column_forbidden",
        "invalid_foreign_key",
        "invalid_vocabulary",
        "timestamp_after_last_sync",
        "missing_audit_log",
    } <= bad_codes

    # 4. Float money & public audit_log source_ip rejected.
    inv_pk = world_store.get_max_pk(IDENTITY_ID, "invoices") + 1
    float_inv = DbRowInsertProposal(
        table_name="invoices",
        pk_int=inv_pk,
        row={
            "id": inv_pk,
            "invoice_no": "INV-2026-9002",
            "order_id": 1,
            "amount_minor": 18450.50,
            "currency": "BTC",
            "status": "paid",
            "issued_at": "2026-12-01T12:00:00Z",
            "due_at": "2026-12-31T12:00:00Z",
            "paid_at": None,
        },
        audit_log=AuditLogProposal(
            actor="unknown_user",
            action="not_a_real_action",
            target="invoice:INV-2026-9002",
            source_ip="203.0.113.5",
            ts="2026-12-05T08:00:00Z",
        ),
    )
    inv_bad = validate_db_row_proposal(
        float_inv,
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
    )
    inv_codes = {i.code for i in inv_bad.issues}
    assert {
        "invalid_money",
        "invalid_vocabulary",
        "missing_paid_at",
        "invalid_audit_actor",
        "invalid_audit_action",
        "invalid_audit_source_ip",
        "timestamp_after_last_sync",
    } <= inv_codes

    # 5. Frozen table / frozen slice / frozen audit_log blocks insert.
    frozen_orders = evaluate_freeze_state(
        [
            SeenLedgerEntry(
                kind="web_page", method="GET", path="/orders", status_code=200
            )
        ]
    )
    res_frozen_table = validate_db_row_proposal(
        _valid_order_proposal(world_store),
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
        freeze_state=frozen_orders,
    )
    assert any(i.code == "db_scope_frozen" for i in res_frozen_table.issues)

    # Admin view freezes audit_log, so even inserting into an unfrozen table fails.
    frozen_admin = evaluate_freeze_state(
        [SeenLedgerEntry(kind="web_page", method="GET", path="/admin", status_code=200)]
    )
    res_frozen_audit = validate_db_row_proposal(
        _valid_order_proposal(world_store),
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
        freeze_state=frozen_admin,
    )
    assert any(i.code == "audit_log_frozen" for i in res_frozen_audit.issues)

    # 6. Non-monotonic DB timestamps and DB text-hygiene leaks rejected ([L-2]).
    backdated_order = _valid_order_proposal(world_store)
    backdated_row = dict(backdated_order.row)
    backdated_row["booked_at"] = "2018-01-01T00:00:00Z"
    backdated_row["cargo_description"] = "fake honeypot shipment decoy-a1b2c3d4 sqlite"
    backdated_audit = AuditLogProposal(
        actor="hsherif",
        action="order_view",
        target="order:VSL2612-9001",
        source_ip="10.20.4.15",
        ts="2018-01-01T00:00:00Z",
        details="canary note",
    )
    res_l2 = validate_db_row_proposal(
        DbRowInsertProposal(
            table_name="orders",
            pk_int=backdated_order.pk_int,
            row=backdated_row,
            audit_log=backdated_audit,
            unique_key="VSL2612-9001",
            fk_refs={"customer_id": 1, "created_by": 3},
            record_ts="2018-01-01T00:00:00Z",
        ),
        world_state=world_store,
        identity_id=IDENTITY_ID,
        universe=universe,
    )
    l2_codes = {i.code for i in res_l2.issues}
    assert {
        "timestamp_not_monotonic",
        "self_revealing_term",
        "host_id_leak",
        "db_engine_leak",
    } <= l2_codes
