"""Unit tests for WorldStateStore and read-only Universe / World State contexts."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from decoy.app.observables import FreezeUnit
from decoy.image.build_seed import build_seed
from decoy.state import (
    DEFAULT_ROOTFS_MANIFEST_PATH,
    WorldStateCollisionError,
    WorldStateStore,
    build_world_state_slice,
)
from decoy.universe.context import (
    DEFAULT_COMPANY_PATH,
    build_universe_slice,
    load_company_universe,
)

TEST_ADMIN_PASSWORD = "test-admin-bait-pw"


@pytest.fixture(scope="module")
def seeded_artifacts(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    out_dir = tmp_path_factory.mktemp("world_state_seed")
    db_path = out_dir / "portal.db"
    sync_path = out_dir / "sync_status.json"
    manifest_path = out_dir / "manifest.json"
    build_seed(
        db_path=db_path,
        sync_status_path=sync_path,
        manifest_path=manifest_path,
        admin_password=TEST_ADMIN_PASSWORD,
        gate_path=None,
    )
    return {
        "db_path": db_path,
        "sync_path": sync_path,
        "manifest_path": manifest_path,
    }


@pytest.fixture(scope="module")
def seed_manifest(seeded_artifacts: dict[str, Path]) -> dict:
    return json.loads(seeded_artifacts["manifest_path"].read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def rootfs_manifest() -> dict:
    return json.loads(DEFAULT_ROOTFS_MANIFEST_PATH.read_text(encoding="utf-8"))


def test_sqlite_pragmas_and_deterministic_baseline_seeding(
    tmp_path: Path,
    seeded_artifacts: dict[str, Path],
    seed_manifest: dict,
    rootfs_manifest: dict,
) -> None:
    db_file = tmp_path / "world_state.db"
    with WorldStateStore(db_file) as store:
        created = store.init_world(
            "id-4a91f20c3b8e1104",
            container_id="decoy-a1b2c3d4",
            login_user="deploy",
            last_sync_at=seed_manifest["last_sync_at"],
            source_host=seed_manifest["source_host"],
            seed_manifest=seeded_artifacts["manifest_path"],
            rootfs_manifest=DEFAULT_ROOTFS_MANIFEST_PATH,
        )
        assert created is True

        world = store.get_world("id-4a91f20c3b8e1104")
        assert world is not None
        assert world["container_id"] == "decoy-a1b2c3d4"
        assert world["login_user"] == "deploy"
        assert world["last_sync_at"] == seed_manifest["last_sync_at"]
        assert world["source_host"] == "alex-db01.corp.vessara.com"

        # 16 rootfs baseline files + 19 portal allowlist files + 2 portal data files
        expected_paths = (
            {entry["dest"] for entry in rootfs_manifest["files"]}
            | {
                f"/opt/portal/{rel}"
                for rel in rootfs_manifest["portal_deploy_allowlist"]["include"]
            }
            | {
                entry["dest"]
                for entry in rootfs_manifest["portal_deploy_allowlist"]["data_files"]
            }
        )
        assert len(expected_paths) == 37
        listed = store.list_paths("id-4a91f20c3b8e1104")
        assert listed == sorted(expected_paths)
        assert store.list_paths("id-4a91f20c3b8e1104", source="baseline") == listed
        assert store.list_paths("id-4a91f20c3b8e1104", source="injected") == []

        for path in (
            "/home/deploy/.bash_history",
            "/opt/backups/nightly_sync.sh",
            "/opt/portal/app.py",
            "/opt/portal/data/portal.db",
            "/opt/portal/data/sync_status.json",
        ):
            assert store.path_exists("id-4a91f20c3b8e1104", path)

        # Baseline repo files get deterministic SHA-256 digests; data files stay None.
        handover = store.get_file("id-4a91f20c3b8e1104", "/home/deploy/HANDOVER.txt")
        assert handover is not None
        assert handover["owner"] == "deploy"
        assert handover["mode"] == "0640"
        assert handover["source"] == "baseline"
        assert isinstance(handover["sha256"], str) and len(handover["sha256"]) == 64

        portal_db = store.get_file("id-4a91f20c3b8e1104", "/opt/portal/data/portal.db")
        assert portal_db is not None
        assert portal_db["owner"] == "root"
        assert portal_db["group_name"] == "portal"
        assert portal_db["mode"] == "0440"
        assert portal_db["sha256"] is None

        # Seeded DB tables, PKs, unique keys, FK refs, and max timestamps.
        assert (
            store.get_table_max_pks("id-4a91f20c3b8e1104") == seed_manifest["max_ids"]
        )
        for table, max_id in seed_manifest["max_ids"].items():
            assert store.get_max_pk("id-4a91f20c3b8e1104", table) == max_id
            assert store.pk_exists("id-4a91f20c3b8e1104", table, 1)
            assert store.pk_exists("id-4a91f20c3b8e1104", table, max_id)
            assert not store.pk_exists("id-4a91f20c3b8e1104", table, max_id + 1)

        assert store.unique_key_exists("id-4a91f20c3b8e1104", "users", "admin")
        assert store.unique_key_exists("id-4a91f20c3b8e1104", "users", "mfahmy")
        assert not store.unique_key_exists("id-4a91f20c3b8e1104", "users", "deploy")
        assert store.unique_key_exists("id-4a91f20c3b8e1104", "customers", "CUS-0001")
        assert store.unique_key_exists(
            "id-4a91f20c3b8e1104", "orders", seed_manifest["orders"][0]["ref"]
        )
        assert store.unique_key_exists(
            "id-4a91f20c3b8e1104",
            "invoices",
            seed_manifest["invoices"][0]["invoice_no"],
        )
        assert store.unique_key_exists("id-4a91f20c3b8e1104", "api_keys", "s3_backups")

        sample_orders = store.list_db_rows("id-4a91f20c3b8e1104", "orders", limit=1)
        assert "customer_id" in sample_orders[0]["fk_refs"]
        assert store.pk_exists(
            "id-4a91f20c3b8e1104",
            "customers",
            sample_orders[0]["fk_refs"]["customer_id"],
        )

        for table in (
            "users",
            "customers",
            "orders",
            "invoices",
            "api_keys",
            "audit_log",
        ):
            max_ts = store.get_max_timestamp("id-4a91f20c3b8e1104", table)
            assert max_ts is not None
            assert max_ts <= seed_manifest["last_sync_at"]
        assert (
            store.get_max_timestamp("id-4a91f20c3b8e1104", "audit_log")
            == seed_manifest["audit_log_max_ts"]
        )

    # Confirm WAL journal mode persisted on disk.
    raw_conn = sqlite3.connect(str(db_file))
    try:
        journal = raw_conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert journal.lower() == "wal"
    finally:
        raw_conn.close()


def test_init_world_is_idempotent_and_preserves_runtime_state(
    tmp_path: Path,
    seed_manifest: dict,
    rootfs_manifest: dict,
) -> None:
    with WorldStateStore(tmp_path / "world_state.db") as store:
        assert (
            store.init_world(
                "id-repeat-0001",
                container_id="decoy-11111111",
                login_user="deploy",
                last_sync_at=seed_manifest["last_sync_at"],
                source_host=seed_manifest["source_host"],
                seed_manifest=seed_manifest,
                rootfs_manifest=rootfs_manifest,
            )
            is True
        )
        store.record_injected_file(
            "id-repeat-0001",
            path="/home/deploy/.aws/credentials",
            owner="deploy",
            group_name="deploy",
            mode="0600",
            mtime="2026-11-21T08:14:00Z",
            content="[default]\naws_access_key_id = VSLK1234567890ABCDEF\n",
        )

        # Second init_world with different metadata must be a safe no-op.
        assert (
            store.init_world(
                "id-repeat-0001",
                container_id="decoy-99999999",
                login_user="admin",
                last_sync_at="2026-12-10T00:00:00Z",
                source_host="other-host",
                seed_manifest=seed_manifest,
                rootfs_manifest=rootfs_manifest,
            )
            is False
        )
        world = store.get_world("id-repeat-0001")
        assert world is not None
        assert world["container_id"] == "decoy-11111111"
        assert world["login_user"] == "deploy"
        assert store.path_exists("id-repeat-0001", "/home/deploy/.aws/credentials")
        assert len(store.list_paths("id-repeat-0001")) == 38


def test_per_identity_isolation(
    tmp_path: Path,
    seed_manifest: dict,
    rootfs_manifest: dict,
) -> None:
    with WorldStateStore(tmp_path / "world_state.db") as store:
        store.init_world(
            "id-attacker-a",
            container_id="decoy-aaaaaaaa",
            login_user="deploy",
            last_sync_at="2026-12-03T06:00:00Z",
            source_host="alex-db01.corp.vessara.com",
            seed_manifest=seed_manifest,
            rootfs_manifest=rootfs_manifest,
        )
        store.init_world(
            "id-attacker-b",
            container_id="decoy-bbbbbbbb",
            login_user="admin",
            last_sync_at="2026-12-03T06:00:00Z",
            source_host="alex-db01.corp.vessara.com",
            seed_manifest=seed_manifest,
            rootfs_manifest=rootfs_manifest,
        )

        # Mutate attacker A only.
        store.record_injected_file(
            "id-attacker-a",
            path="/home/deploy/.aws/credentials",
            owner="deploy",
            group_name="deploy",
            mode="0600",
            mtime="2026-11-21T08:14:00Z",
            content="aws_key_a",
        )
        next_key_pk = store.get_max_pk("id-attacker-a", "api_keys") + 1
        store.record_injected_db_row(
            "id-attacker-a",
            table_name="api_keys",
            pk_int=next_key_pk,
            unique_key="carrier_backup_sync",
            fk_refs={"owner_user_id": 2},
            record_ts="2026-12-01T12:00:00Z",
            summary={"id": next_key_pk, "label": "carrier_backup_sync"},
        )
        store.record_honeytoken(
            "id-attacker-a",
            token_id="awskey-aaaa1111",
            kind="aws_key",
            target_path="/home/deploy/.aws/credentials",
            metadata={"secret_preview": "VSLK****CDEF"},
        )
        store.update_sync_status("id-attacker-a", last_sync_at="2026-12-05T06:00:00Z")

        # Attacker B must remain completely unaffected and able to use the same path/PK.
        assert not store.path_exists("id-attacker-b", "/home/deploy/.aws/credentials")
        assert not store.pk_exists("id-attacker-b", "api_keys", next_key_pk)
        assert not store.unique_key_exists(
            "id-attacker-b", "api_keys", "carrier_backup_sync"
        )
        assert store.list_honeytokens("id-attacker-b") == []
        world_b = store.get_world("id-attacker-b")
        assert world_b is not None
        assert world_b["last_sync_at"] == "2026-12-03T06:00:00Z"

        store.record_injected_file(
            "id-attacker-b",
            path="/home/deploy/.aws/credentials",
            owner="deploy",
            group_name="deploy",
            mode="0600",
            mtime="2026-11-22T09:00:00Z",
            content="aws_key_b",
        )
        assert store.path_exists("id-attacker-b", "/home/deploy/.aws/credentials")


def test_mutations_collisions_and_queries(
    tmp_path: Path,
    seed_manifest: dict,
    rootfs_manifest: dict,
) -> None:
    with WorldStateStore(tmp_path / "world_state.db") as store:
        assert store.get_world("id-missing") is None
        with pytest.raises(KeyError):
            store.update_sync_status("id-missing", last_sync_at="2026-12-04T06:00:00Z")

        store.init_world(
            "id-mut-0001",
            container_id="decoy-1234abcd",
            login_user="deploy",
            last_sync_at=seed_manifest["last_sync_at"],
            source_host=seed_manifest["source_host"],
            seed_manifest=seed_manifest,
            rootfs_manifest=rootfs_manifest,
        )

        # File collision against baseline and against injected path.
        with pytest.raises(WorldStateCollisionError):
            store.record_injected_file(
                "id-mut-0001",
                path="/home/deploy/HANDOVER.txt",
                owner="deploy",
                group_name="deploy",
                mode="0640",
            )
        with pytest.raises(ValueError):
            store.record_injected_file(
                "id-mut-0001",
                path="/home/deploy/../etc/passwd",
                owner="deploy",
                group_name="deploy",
                mode="0640",
            )

        store.record_injected_file(
            "id-mut-0001",
            path="/opt/backups/s3_sync.env",
            owner="deploy",
            group_name="deploy",
            mode="0600",
            mtime="2026-12-02T18:00:00Z",
            content="S3_BUCKET=vessara-backups-alex\n",
        )
        injected_file = store.get_file("id-mut-0001", "/opt/backups/s3_sync.env")
        assert injected_file is not None
        assert injected_file["source"] == "injected"
        assert (
            isinstance(injected_file["sha256"], str)
            and len(injected_file["sha256"]) == 64
        )
        assert "/opt/backups/s3_sync.env" in store.list_paths(
            "id-mut-0001", source="injected"
        )

        with pytest.raises(WorldStateCollisionError):
            store.record_injected_file(
                "id-mut-0001",
                path="/opt/backups/s3_sync.env",
                owner="deploy",
                group_name="deploy",
                mode="0600",
            )

        # DB row insert + PK/unique_key collision + max timestamp update.
        next_order_pk = store.get_max_pk("id-mut-0001", "orders") + 1
        store.record_injected_db_row(
            "id-mut-0001",
            table_name="orders",
            pk_int=next_order_pk,
            unique_key="VSL2612-9901",
            fk_refs={"customer_id": 1, "created_by": 3},
            record_ts="2026-12-03T05:59:59Z",
            summary={
                "id": next_order_pk,
                "ref": "VSL2612-9901",
                "customer_id": 1,
                "status": "booked",
                "booked_at": "2026-12-03T05:59:59Z",
                "delivered_at": None,
            },
        )
        assert store.get_max_pk("id-mut-0001", "orders") == next_order_pk
        assert store.pk_exists("id-mut-0001", "orders", next_order_pk)
        assert store.unique_key_exists("id-mut-0001", "orders", "VSL2612-9901")
        assert (
            store.get_max_timestamp("id-mut-0001", "orders") == "2026-12-03T05:59:59Z"
        )

        with pytest.raises(WorldStateCollisionError):
            store.record_injected_db_row(
                "id-mut-0001",
                table_name="orders",
                pk_int=next_order_pk,
                unique_key="VSL2612-9902",
            )
        with pytest.raises(WorldStateCollisionError):
            store.record_injected_db_row(
                "id-mut-0001",
                table_name="orders",
                pk_int=next_order_pk + 1,
                unique_key="VSL2612-9901",
            )
        with pytest.raises(ValueError):
            store.record_injected_db_row(
                "id-mut-0001",
                table_name="nonexistent_table",
                pk_int=1,
            )

        # Honeytokens (file + DB) and collision check.
        store.record_honeytoken(
            "id-mut-0001",
            token_id="awskey-1a2b3c4d",
            kind="aws_key",
            target_path="/opt/backups/s3_sync.env",
            planted_at="2026-12-03T07:00:00Z",
            metadata={"key_value": "VSLKABCDEF1234567890"},
        )
        store.record_honeytoken(
            "id-mut-0001",
            token_id="apikey-9f8e7d6c",
            kind="internal_api_key",
            db_table="api_keys",
            db_pk=6,
            planted_at="2026-12-03T07:05:00Z",
            metadata={"label": "customs_bridge_ro"},
        )
        tokens = store.list_honeytokens("id-mut-0001")
        assert [t["token_id"] for t in tokens] == [
            "awskey-1a2b3c4d",
            "apikey-9f8e7d6c",
        ]
        assert tokens[0]["metadata"] == {"key_value": "VSLKABCDEF1234567890"}
        assert tokens[1]["db_table"] == "api_keys"
        assert tokens[1]["db_pk"] == 6

        with pytest.raises(WorldStateCollisionError):
            store.record_honeytoken(
                "id-mut-0001",
                token_id="awskey-1a2b3c4d",
                kind="aws_key",
            )

        # Sync status update.
        store.update_sync_status(
            "id-mut-0001",
            last_sync_at="2026-12-04T06:00:00Z",
            source_host="alex-db01.corp.vessara.com",
        )
        updated_world = store.get_world("id-mut-0001")
        assert updated_world is not None
        assert updated_world["last_sync_at"] == "2026-12-04T06:00:00Z"


def test_build_universe_slice_compact_and_secret_free() -> None:
    company = load_company_universe(DEFAULT_COMPANY_PATH)
    uni_slice = build_universe_slice(company)

    # Default call without argument must match.
    assert uni_slice == build_universe_slice()

    expected_keys = {
        "identity",
        "sites",
        "departments",
        "hosts",
        "staff",
        "service_accounts",
        "projects",
        "customers",
        "services",
        "cloud",
        "timeline",
        "patterns",
        "vocabulary",
        "forbidden",
    }
    assert set(uni_slice.keys()) == expected_keys
    assert uni_slice["identity"]["domain"] == "vessara.com"
    assert uni_slice["identity"]["internal_domain"] == "corp.vessara.com"
    assert len(uni_slice["staff"]) == 12
    assert len(uni_slice["customers"]) == 12
    assert {a["username"] for a in uni_slice["service_accounts"]} == {
        "deploy",
        "admin",
        "backup",
    }
    assert uni_slice["patterns"]["aws_key"] == "VSLK[0-9A-Z]{16}"
    assert uni_slice["patterns"]["internal_api_key"] == "vsk_live_[0-9a-z]{24}"
    assert "EGP" in uni_slice["vocabulary"]["currencies"]

    # Internal notes and any credential-looking material must never appear.
    for acct in uni_slice["service_accounts"]:
        assert "note" not in acct
        assert "password" not in acct

    serialized = json.dumps(uni_slice)
    for forbidden in (
        "admin123",
        "deploy2024",
        "pbkdf2",
        "password_hash",
        "key_value",
        "AKIA",
        "ghp_",
        "sk-",
        "xoxb-",
        "vsk_live_0",
        "VSLK0",
    ):
        assert forbidden not in serialized


def test_build_world_state_slice_bounded_freeze_passthrough_and_no_honeytoken_leak(
    tmp_path: Path,
    seed_manifest: dict,
    rootfs_manifest: dict,
) -> None:
    with WorldStateStore(tmp_path / "world_state.db") as store:
        store.init_world(
            "id-ctx-0001",
            container_id="decoy-cafe1234",
            login_user="deploy",
            last_sync_at=seed_manifest["last_sync_at"],
            source_host=seed_manifest["source_host"],
            seed_manifest=seed_manifest,
            rootfs_manifest=rootfs_manifest,
        )
        store.record_injected_file(
            "id-ctx-0001",
            path="/home/deploy/.aws/credentials",
            owner="deploy",
            group_name="deploy",
            mode="0600",
            mtime="2026-11-21T08:14:00Z",
            content="injected",
        )
        store.record_honeytoken(
            "id-ctx-0001",
            token_id="tok-supersecret-998877",
            kind="aws_key",
            target_path="/home/deploy/.aws/credentials",
            metadata={
                "secret_value": "VSLKSECRETVALUE99887",
                "callback_url": "http://callback.invalid/t/tok-supersecret-998877",
            },
        )

        ws_slice = build_world_state_slice(
            store,
            "id-ctx-0001",
            frozen_paths=[
                "/home/deploy/HANDOVER.txt",
                "/home/deploy/.bash_history",
                "/home/deploy/HANDOVER.txt",
            ],
            frozen_db_scopes=[
                FreezeUnit.for_table("customers"),
                FreezeUnit.for_slice("orders", "customer_id", 1),
                {
                    "kind": "absent_row",
                    "table": "orders",
                    "column": "ref",
                    "value": "VSL9999-0001",
                },
            ],
            max_samples=3,
        )

        # Default call (include_internal_ids=False) returns only the 7 prompt-safe keys.
        assert set(ws_slice.keys()) == {
            "last_sync_at",
            "source_host",
            "login_user",
            "existing_paths",
            "frozen_paths",
            "frozen_db_scopes",
            "reference_samples",
        }
        assert ws_slice["last_sync_at"] == seed_manifest["last_sync_at"]
        assert ws_slice["source_host"] == "alex-db01.corp.vessara.com"
        assert ws_slice["login_user"] == "deploy"
        assert "/home/deploy/.aws/credentials" in ws_slice["existing_paths"]
        assert ws_slice["frozen_paths"] == [
            "/home/deploy/.bash_history",
            "/home/deploy/HANDOVER.txt",
        ]
        assert ws_slice["frozen_db_scopes"] == [
            {"kind": "table", "table": "customers"},
            {"kind": "slice", "table": "orders", "column": "customer_id", "value": 1},
            {
                "kind": "absent_row",
                "table": "orders",
                "column": "ref",
                "value": "VSL9999-0001",
            },
        ]

        samples = ws_slice["reference_samples"]
        assert set(samples.keys()) == {"customers", "orders", "invoices", "staff"}
        for key in ("customers", "orders", "invoices", "staff"):
            assert len(samples[key]) == 3

        # Anchor customers are selected first and stripped of internal bookkeeping.
        assert [c["code"] for c in samples["customers"]] == [
            "CUS-0001",
            "CUS-0002",
            "CUS-0003",
        ]
        assert all(
            "is_anchor" not in c and "source" not in c for c in samples["customers"]
        )
        assert all(s["username"] != "admin" for s in samples["staff"])

        # Zero honeytoken, host-side ID, or internal bookkeeping leakage in prompt slice.
        serialized = json.dumps(ws_slice)
        for leak in (
            "id-ctx-0001",
            "decoy-cafe1234",
            "table_max_pks",
            "tok-supersecret-998877",
            "VSLKSECRETVALUE99887",
            "world_honeytokens",
            "token_id",
            "is_anchor",
            "metadata_json",
        ):
            assert leak not in serialized

        # Injector-internal mode explicitly includes identity_id, container_id, table_max_pks.
        internal_slice = build_world_state_slice(
            store,
            "id-ctx-0001",
            max_samples=2,
            include_internal_ids=True,
        )
        assert internal_slice["identity_id"] == "id-ctx-0001"
        assert internal_slice["container_id"] == "decoy-cafe1234"
        assert internal_slice["table_max_pks"] == seed_manifest["max_ids"]
        assert "tok-supersecret-998877" not in json.dumps(internal_slice)

        # max_samples=0 produces empty sample lists, negative raises ValueError.
        zero_slice = build_world_state_slice(store, "id-ctx-0001", max_samples=0)
        assert all(v == [] for v in zero_slice["reference_samples"].values())

        with pytest.raises(ValueError):
            build_world_state_slice(store, "id-ctx-0001", max_samples=-1)

        with pytest.raises(KeyError):
            build_world_state_slice(store, "id-unknown")


def test_world_state_slice_projects_dir_and_suffix_freezes_without_web_404s(
    tmp_path: Path,
    seed_manifest: dict,
    rootfs_manifest: dict,
) -> None:
    from decoy.injector import SeenLedgerEntry, evaluate_freeze_state

    with WorldStateStore(tmp_path / "world_state.db") as store:
        store.init_world(
            "id-freeze-ctx",
            container_id="decoy-feedbeef",
            login_user="deploy",
            last_sync_at=seed_manifest["last_sync_at"],
            source_host=seed_manifest["source_host"],
            seed_manifest=seed_manifest,
            rootfs_manifest=rootfs_manifest,
        )

        freeze = evaluate_freeze_state(
            [
                SeenLedgerEntry(
                    kind="ssh_read",
                    path="/home/deploy/HANDOVER.txt",
                    abs_path="/home/deploy/HANDOVER.txt",
                ),
                SeenLedgerEntry(
                    kind="ssh_listed",
                    path="/opt/backups",
                    abs_path="/opt/backups",
                ),
                SeenLedgerEntry(
                    kind="ssh_read",
                    path="credentials",
                    abs_path=None,
                ),
                SeenLedgerEntry(
                    kind="ssh_listed",
                    path=".aws",
                    abs_path=None,
                ),
                SeenLedgerEntry(
                    kind="web_page",
                    method="GET",
                    path="/orders/VSL9999-0001",
                    status_code=404,
                ),
                SeenLedgerEntry(
                    kind="web_page",
                    method="GET",
                    path="/missing/probe",
                    status_code=404,
                ),
            ],
            login_user="deploy",
        )

        ws_slice = build_world_state_slice(
            store,
            "id-freeze-ctx",
            freeze_state=freeze,
        )
        assert set(ws_slice.keys()) == {
            "last_sync_at",
            "source_host",
            "login_user",
            "existing_paths",
            "frozen_paths",
            "frozen_db_scopes",
            "reference_samples",
        }
        assert "/home/deploy/HANDOVER.txt" in ws_slice["frozen_paths"]
        assert "/opt/backups/*" in ws_slice["frozen_paths"]
        assert "*/credentials" in ws_slice["frozen_paths"]
        assert "*/.aws/*" in ws_slice["frozen_paths"]
        # Web URL 404 paths must never pollute container filesystem frozen_paths.
        assert "/orders/VSL9999-0001" not in ws_slice["frozen_paths"]
        assert "/missing/probe" not in ws_slice["frozen_paths"]
        # Detail 404 absent_row is preserved in frozen_db_scopes.
        assert any(
            s.get("scope") == "absent_row" and s.get("key") == "VSL9999-0001"
            for s in ws_slice["frozen_db_scopes"]
        )


def test_replace_container_atomic_honeytokens_and_thread_safety(
    tmp_path: Path,
    seed_manifest: dict,
    rootfs_manifest: dict,
) -> None:
    from concurrent.futures import ThreadPoolExecutor

    with WorldStateStore(tmp_path / "world_state.db") as store:
        store.init_world(
            "id-swap-01",
            container_id="decoy-00001111",
            login_user="deploy",
            last_sync_at="2026-12-03T06:00:00Z",
            source_host="alex-db01.corp.vessara.com",
            seed_manifest=seed_manifest,
            rootfs_manifest=rootfs_manifest,
        )
        store.record_injected_file_with_honeytoken(
            "id-swap-01",
            path="/home/deploy/.aws/credentials",
            owner="deploy",
            group_name="deploy",
            mode="0600",
            token_id="awskey-atomic01",
            kind="aws_key",
            content="secret",
        )
        assert store.token_id_exists("awskey-atomic01") is True
        assert store.path_exists("id-swap-01", "/home/deploy/.aws/credentials") is True

        # Atomic rollback: duplicate token_id must not leave partial world_files row.
        with pytest.raises(WorldStateCollisionError):
            store.record_injected_file_with_honeytoken(
                "id-swap-01",
                path="/home/deploy/orphan_test.txt",
                owner="deploy",
                group_name="deploy",
                mode="0600",
                token_id="awskey-atomic01",
                kind="aws_key",
                content="secret2",
            )
        assert not store.path_exists("id-swap-01", "/home/deploy/orphan_test.txt")

        # Same container_id stays idempotent even with reset_on_container_swap=True.
        assert (
            store.init_world(
                "id-swap-01",
                container_id="decoy-00001111",
                login_user="deploy",
                last_sync_at="2026-12-03T06:00:00Z",
                source_host="alex-db01.corp.vessara.com",
                seed_manifest=seed_manifest,
                rootfs_manifest=rootfs_manifest,
                reset_on_container_swap=True,
            )
            is False
        )
        assert store.path_exists("id-swap-01", "/home/deploy/.aws/credentials") is True

        # Different container_id swaps cleanly and resets lost runtime state.
        assert (
            store.init_world(
                "id-swap-01",
                container_id="decoy-22223333",
                login_user="deploy",
                last_sync_at="2026-12-05T06:00:00Z",
                source_host="alex-db01.corp.vessara.com",
                seed_manifest=seed_manifest,
                rootfs_manifest=rootfs_manifest,
                reset_on_container_swap=True,
            )
            is True
        )
        swapped = store.get_world("id-swap-01")
        assert swapped is not None
        assert swapped["container_id"] == "decoy-22223333"
        assert swapped["last_sync_at"] == "2026-12-05T06:00:00Z"
        assert not store.path_exists("id-swap-01", "/home/deploy/.aws/credentials")
        assert store.token_id_exists("awskey-atomic01") is False

        # Concurrent multi-thread reads and writes succeed safely.
        def _worker(idx: int) -> bool:
            path = f"/tmp/thread_probe_{idx}.txt"
            store.record_injected_file(
                "id-swap-01",
                path=path,
                owner="deploy",
                group_name="deploy",
                mode="0600",
                content=f"worker-{idx}",
            )
            return store.path_exists("id-swap-01", path)

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(_worker, range(8)))
        assert all(results)
