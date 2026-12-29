"""Comprehensive unit tests for Phase 3 Milestone 2: host-side InjectorEngine,
TOCTOU freeze pipeline, bounded detail-page resolution, and Redis consumer.
"""

from __future__ import annotations

import importlib
import json
import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import httpx
import pytest

from decoy.image.build_seed import build_seed_manifest
from decoy.injector import (
    HONEYTOKEN_PLACEHOLDER,
    BrainArtifactClient,
    ControllerInjectError,
    FileArtifactProposal,
    InjectFileResult,
    InjectorConfig,
    InjectorEngine,
    InMemorySeenLedgerReader,
    SeenLedgerEntry,
    ensure_group,
    evaluate_freeze_state,
    is_db_insert_frozen,
    make_world_entity_ids_resolver,
    run_consumer,
)
from decoy.state import (
    WorldStateStore,
    build_world_state_slice,
)
from decoy.universe.context import build_universe_slice

IDENTITY_ID = "id-4a91f20c3b8e1104"
SESSION_ID = "sess-20261204-0001"
CONTAINER_ID = "decoy-a1b2c3d4"
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


@pytest.fixture(scope="module")
def seed_manifest() -> dict[str, Any]:
    return build_seed_manifest()


@pytest.fixture(scope="module")
def universe() -> dict[str, Any]:
    return build_universe_slice()


class _RecordingPublisher:
    def __init__(self, call_log: list[str]) -> None:
        self.call_log = call_log
        self.events: list[dict[str, Any]] = []

    def publish_event(self, event: Mapping[str, Any]) -> None:
        self.call_log.append("publish_event")
        self.events.append(dict(event))


class _RecordingController:
    def __init__(
        self,
        call_log: list[str],
        *,
        containers: list[dict[str, Any]] | None = None,
        inject_error: Exception | None = None,
    ) -> None:
        self.call_log = call_log
        self.containers = list(containers or [])
        self.inject_error = inject_error
        self.injected: list[tuple[str, FileArtifactProposal]] = []

    def inject_file(
        self, container_id: str, proposal: FileArtifactProposal
    ) -> InjectFileResult:
        self.call_log.append("inject_file")
        if self.inject_error is not None:
            raise self.inject_error
        self.injected.append((container_id, proposal))
        return InjectFileResult(ok=True, path=proposal.target_path, mtime_set=True)

    def find_container_for_identity(self, identity_id: str) -> dict[str, Any] | None:
        self.call_log.append("find_container")
        for item in self.containers:
            if item.get("identity_id") == identity_id:
                return dict(item)
        return None


def _profile_msg_json(
    *,
    identity_id: str = IDENTITY_ID,
    session_id: str = SESSION_ID,
    goal: str = "credential_hunting",
    ts: str = "2026-12-04T09:10:00Z",
) -> str:
    return json.dumps(
        {
            "schema_version": "0.2",
            "session_id": session_id,
            "identity_id": identity_id,
            "ts": ts,
            "profile": {
                "schema_version": "0.2",
                "actor_type": "human",
                "goal": goal,
                "target_keywords": ["aws", ".env"],
                "skill_level": "medium",
                "domain": "both",
                "environment": "linux_server",
                "confidence": 0.85,
                "events_seen": 4,
            },
        }
    )


def _action_msg_json(
    *,
    action: str = "add_file",
    artifact_type: str | None = "internal_note",
    severity: str | None = None,
    rationale: str = "Attacker enumerated home directory.",
    identity_id: str = IDENTITY_ID,
    session_id: str = SESSION_ID,
    ts: str = "2026-12-04T09:11:00Z",
) -> str:
    return json.dumps(
        {
            "schema_version": "0.2",
            "session_id": session_id,
            "identity_id": identity_id,
            "ts": ts,
            "proposal": {
                "schema_version": "0.2",
                "action": action,
                "rationale": rationale,
                "severity": severity,
                "artifact_type": artifact_type,
            },
        }
    )


def _make_mock_brain(
    handler: Callable[[dict[str, Any]], dict[str, Any]],
) -> tuple[BrainArtifactClient, httpx.Client, list[dict[str, Any]]]:
    captured: list[dict[str, Any]] = []

    def transport_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured.append(body)
        return httpx.Response(200, json=handler(body))

    http_client = httpx.Client(transport=httpx.MockTransport(transport_handler))
    brain_client = BrainArtifactClient("http://brain.local:8100", client=http_client)
    return brain_client, http_client, captured


def _make_engine(
    tmp_path: Path,
    *,
    seed_manifest: dict[str, Any],
    universe: dict[str, Any],
    brain_client: BrainArtifactClient,
    seen_reader: InMemorySeenLedgerReader,
    file_injector: Any,
    event_publisher: Any,
) -> tuple[InjectorEngine, WorldStateStore]:
    store = WorldStateStore(tmp_path / "world_state.db")
    engine = InjectorEngine(
        world_state=store,
        seen_reader=seen_reader,
        brain_client=brain_client,
        file_injector=file_injector,
        event_publisher=event_publisher,
        universe_slice=universe,
        seed_manifest=seed_manifest,
        session_lookup_retries=2,
        session_lookup_delay_s=0.0,
        sleep_fn=lambda _s: None,
    )
    return engine, store


# ---------------------------------------------------------------------------
# 1. Unseen path injection (add_file & raise_realism) + mtime synthesis
# ---------------------------------------------------------------------------


def test_unseen_path_add_file_and_raise_realism_synthesize_mtime_and_update_world_state(
    tmp_path: Path,
    seed_manifest: dict[str, Any],
    universe: dict[str, Any],
) -> None:
    call_log: list[str] = []
    publisher = _RecordingPublisher(call_log)
    controller = _RecordingController(call_log)
    seen_reader = InMemorySeenLedgerReader(
        sessions_by_identity={
            IDENTITY_ID: {
                "session_id": SESSION_ID,
                "username": "deploy",
                "container_id": CONTAINER_ID,
            }
        }
    )

    responses = iter(
        [
            {
                "status": "ok",
                "artifact": {
                    "schema_version": "0.2",
                    "artifact_type": "internal_note",
                    "target_path": "/home/deploy/ops_shift_notes.txt",
                    "content": (
                        "Shift handover 2026-11-28 by yadel on alex-app01.corp.vessara.com.\n"
                        "Checked CUS-0001 manifest queue for project VSP-2026-01.\n"
                    ),
                    "honeytoken_kind": None,
                    "owner": "deploy",
                    "group": "deploy",
                    "mode": "0640",
                    "mtime": None,  # Brain omitted mtime -> engine must synthesize
                    "referenced_entities": {
                        "staff_usernames": ["yadel"],
                        "customer_codes": ["CUS-0001"],
                        "project_codes": ["VSP-2026-01"],
                        "hosts": ["alex-app01.corp.vessara.com"],
                    },
                },
                "used_fallback": False,
                "source": "ollama",
                "error": None,
            },
            {
                "status": "ok",
                "artifact": {
                    "schema_version": "0.2",
                    "artifact_type": "backup_manifest_or_log",
                    "target_path": "/opt/backups/sync_summary_202611.log",
                    "content": (
                        "2026-11-30 sync completed from alex-db01.corp.vessara.com\n"
                        "Bucket: vessara-backups-alex\n"
                    ),
                    "honeytoken_kind": None,
                    "owner": "deploy",
                    "group": "deploy",
                    "mode": "0640",
                    "mtime": None,
                    "referenced_entities": {
                        "staff_usernames": [],
                        "customer_codes": [],
                        "project_codes": [],
                        "hosts": ["alex-db01.corp.vessara.com"],
                    },
                },
                "used_fallback": True,
                "source": "stub",
                "error": None,
            },
        ]
    )

    brain_client, http_client, captured_brain = _make_mock_brain(
        lambda _req: next(responses)
    )
    engine, store = _make_engine(
        tmp_path,
        seed_manifest=seed_manifest,
        universe=universe,
        brain_client=brain_client,
        seen_reader=seen_reader,
        file_injector=controller,
        event_publisher=publisher,
    )
    try:
        assert engine.handle_profile_payload(_profile_msg_json()) is True

        # 1. add_file
        res1 = engine.handle_action_payload(
            _action_msg_json(action="add_file", artifact_type="internal_note")
        )
        assert res1.status == "injected"
        assert res1.reason is None
        assert res1.target_path == "/home/deploy/ops_shift_notes.txt"
        assert res1.container_id == CONTAINER_ID
        assert res1.used_fallback is False

        # Host IDs never leaked inside world_state_slice sent to Brain.
        ws_sent = captured_brain[0]["world_state_slice"]
        assert "identity_id" not in ws_sent
        assert "container_id" not in ws_sent
        assert "table_max_pks" not in ws_sent

        # Controller received explicit owner/group/mode and synthesized UTC mtime.
        assert len(controller.injected) == 1
        cid1, prop1 = controller.injected[0]
        assert cid1 == CONTAINER_ID
        assert prop1.owner == "deploy"
        assert prop1.group == "deploy"
        assert prop1.mode == "0640"
        assert prop1.mtime is not None
        assert ISO_UTC_RE.match(prop1.mtime)
        assert "2026-11-28T00:00:00Z" <= prop1.mtime <= seed_manifest["last_sync_at"]

        # World state updated and reflected in subsequent build_world_state_slice().
        assert store.path_exists(IDENTITY_ID, "/home/deploy/ops_shift_notes.txt")
        ws_slice = build_world_state_slice(store, IDENTITY_ID)
        assert "/home/deploy/ops_shift_notes.txt" in ws_slice["existing_paths"]

        # 2. raise_realism
        res2 = engine.handle_action_payload(
            _action_msg_json(
                action="raise_realism",
                artifact_type="backup_manifest_or_log",
                ts="2026-12-04T09:12:00Z",
            )
        )
        assert res2.status == "injected"
        assert res2.used_fallback is True
        assert res2.target_path == "/opt/backups/sync_summary_202611.log"
        assert store.path_exists(IDENTITY_ID, "/opt/backups/sync_summary_202611.log")
        assert (
            "/home/deploy/ops_shift_notes.txt"
            in (captured_brain[1]["world_state_slice"]["existing_paths"])
        )
        assert publisher.events == []
    finally:
        store.close()
        http_client.close()


# ---------------------------------------------------------------------------
# 2. Honeytoken planting (strict register-before-plant)
# ---------------------------------------------------------------------------


def test_plant_honeytoken_register_before_plant_and_world_state(
    tmp_path: Path,
    seed_manifest: dict[str, Any],
    universe: dict[str, Any],
) -> None:
    common_events = importlib.import_module("common.events")
    call_log: list[str] = []
    publisher = _RecordingPublisher(call_log)
    controller = _RecordingController(call_log)
    seen_reader = InMemorySeenLedgerReader(
        sessions_by_identity={
            IDENTITY_ID: {
                "session_id": SESSION_ID,
                "username": "deploy",
                "container_id": CONTAINER_ID,
            }
        }
    )

    brain_client, http_client, _ = _make_mock_brain(
        lambda _req: {
            "status": "ok",
            "artifact": {
                "schema_version": "0.2",
                "artifact_type": "aws_credentials",
                "target_path": "/home/deploy/.aws/credentials",
                "content": (
                    "[default]\n"
                    "# nightly backup upload (alex-app01 -> vessara-backups-alex)\n"
                    f"aws_access_key_id = {HONEYTOKEN_PLACEHOLDER}\n"
                    "aws_secret_access_key = vjASde5KgyNdHocfCBeqfLCd5MhpRRNdMNAdpcL7\n"
                    "region = eu-central-1\n"
                ),
                "honeytoken_kind": "aws_key",
                "owner": "deploy",
                "group": "deploy",
                "mode": "0600",
                "mtime": "2026-11-21T08:14:00Z",
                "referenced_entities": {
                    "staff_usernames": ["yadel"],
                    "customer_codes": [],
                    "project_codes": ["VSP-2026-01"],
                    "hosts": ["alex-app01.corp.vessara.com"],
                },
            },
            "used_fallback": False,
            "source": "ollama",
            "error": None,
        }
    )

    engine, store = _make_engine(
        tmp_path,
        seed_manifest=seed_manifest,
        universe=universe,
        brain_client=brain_client,
        seen_reader=seen_reader,
        file_injector=controller,
        event_publisher=publisher,
    )
    try:
        engine.handle_profile_payload(_profile_msg_json())
        res = engine.handle_action_payload(
            _action_msg_json(
                action="plant_honeytoken",
                artifact_type="aws_credentials",
                rationale="Attacker hunted AWS credentials.",
            )
        )
        assert res.status == "planted"
        assert res.reason is None
        assert res.token_id is not None
        assert res.target_path == "/home/deploy/.aws/credentials"

        # Strict register-before-plant ordering.
        assert call_log == ["publish_event", "inject_file"]

        # Emitted honeytoken_planted event passes common.events.Event schema.
        assert len(publisher.events) == 1
        validated = common_events.Event.model_validate(publisher.events[0])
        assert validated.type.value == "honeytoken_planted"
        assert validated.payload["token_id"] == res.token_id
        assert validated.payload["kind"] == "aws_key"
        assert validated.payload["path"] == "/home/deploy/.aws/credentials"

        # Injected content substituted {{HONEYTOKEN}} with VSLK... key.
        _, planted_prop = controller.injected[0]
        assert HONEYTOKEN_PLACEHOLDER not in planted_prop.content
        assert re.search(r"VSLK[0-9A-Z]{16}", planted_prop.content)

        # World State recorded both world_files and world_honeytokens.
        assert store.path_exists(IDENTITY_ID, "/home/deploy/.aws/credentials")
        tokens = store.list_honeytokens(IDENTITY_ID)
        assert len(tokens) == 1
        assert tokens[0]["token_id"] == res.token_id
        assert tokens[0]["target_path"] == "/home/deploy/.aws/credentials"
    finally:
        store.close()
        http_client.close()


# ---------------------------------------------------------------------------
# 3. Freeze rule — viewed files & listed directories
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("seen_entry", "target_path"),
    [
        (
            SeenLedgerEntry(
                kind="ssh_read",
                path="/home/deploy/.aws/credentials",
                abs_path="/home/deploy/.aws/credentials",
            ),
            "/home/deploy/.aws/credentials",
        ),
        (
            SeenLedgerEntry(
                kind="ssh_read",
                path="~/.aws/credentials",
                abs_path=None,
            ),
            "/home/deploy/.aws/credentials",
        ),
        (
            SeenLedgerEntry(
                kind="ssh_read",
                path=".aws/credentials",
                abs_path=None,
            ),
            "/home/deploy/.aws/credentials",
        ),
        (
            SeenLedgerEntry(
                kind="ssh_listed",
                path="~/.aws",
                abs_path=None,
            ),
            "/home/deploy/.aws/credentials",
        ),
        (
            SeenLedgerEntry(
                kind="ssh_listed",
                path="/opt/backups",
                abs_path="/opt/backups",
            ),
            "/opt/backups/export.env",
        ),
    ],
)
def test_freeze_rule_blocks_viewed_files_and_listed_dirs(
    tmp_path: Path,
    seed_manifest: dict[str, Any],
    universe: dict[str, Any],
    seen_entry: SeenLedgerEntry,
    target_path: str,
) -> None:
    call_log: list[str] = []
    publisher = _RecordingPublisher(call_log)
    controller = _RecordingController(call_log)
    seen_reader = InMemorySeenLedgerReader(
        entries_by_identity={IDENTITY_ID: [seen_entry]},
        sessions_by_identity={
            IDENTITY_ID: {
                "session_id": SESSION_ID,
                "username": "deploy",
                "container_id": CONTAINER_ID,
            }
        },
    )
    brain_client, http_client, _ = _make_mock_brain(
        lambda _req: {
            "status": "ok",
            "artifact": {
                "schema_version": "0.2",
                "artifact_type": "internal_note",
                "target_path": target_path,
                "content": "Backup check on alex-app01.corp.vessara.com.\n",
                "owner": "deploy",
                "group": "deploy",
                "mode": "0640",
                "mtime": "2026-11-20T08:00:00Z",
            },
            "used_fallback": False,
            "source": "ollama",
            "error": None,
        }
    )

    engine, store = _make_engine(
        tmp_path,
        seed_manifest=seed_manifest,
        universe=universe,
        brain_client=brain_client,
        seen_reader=seen_reader,
        file_injector=controller,
        event_publisher=publisher,
    )
    try:
        engine.handle_profile_payload(_profile_msg_json())
        res = engine.handle_action_payload(
            _action_msg_json(action="add_file", artifact_type="internal_note")
        )
        assert res.status == "rejected"
        assert res.reason == "path_frozen"
        assert any(i.code == "path_frozen" for i in res.validation_issues)
        assert controller.injected == []
        assert call_log == []
        assert not store.path_exists(IDENTITY_ID, target_path)
    finally:
        store.close()
        http_client.close()


# ---------------------------------------------------------------------------
# 4. Freeze rule — 404 stays 404, unauthenticated redirects & bounded detail
# ---------------------------------------------------------------------------


def test_freeze_rule_404_stays_404_redirects_and_bounded_detail_resolution(
    tmp_path: Path,
    seed_manifest: dict[str, Any],
    universe: dict[str, Any],
) -> None:
    call_log: list[str] = []
    publisher = _RecordingPublisher(call_log)
    controller = _RecordingController(call_log)
    seeded_order = seed_manifest["orders"][0]
    seeded_ref = str(seeded_order["ref"])
    seeded_cid = int(seeded_order["customer_id"])

    seen_reader = InMemorySeenLedgerReader(
        entries_by_identity={
            IDENTITY_ID: [
                # Nonexistent SSH read
                SeenLedgerEntry(
                    kind="ssh_read",
                    path="/opt/backups/missing.env",
                    abs_path="/opt/backups/missing.env",
                ),
                # Nonexistent HTTP path 404
                SeenLedgerEntry(
                    kind="web_page",
                    method="GET",
                    path="/dump.sql",
                    status_code=404,
                ),
                # Portal detail 404
                SeenLedgerEntry(
                    kind="web_page",
                    method="GET",
                    path="/orders/VSL2612-9999",
                    status_code=404,
                ),
                # Unauthenticated redirect -> freezes nothing
                SeenLedgerEntry(
                    kind="web_page",
                    method="GET",
                    path="/customers",
                    status_code=302,
                    redirect_location="/login",
                ),
                # Authenticated order detail 200 -> bounded customer row only
                SeenLedgerEntry(
                    kind="web_page",
                    method="GET",
                    path=f"/orders/{seeded_ref}",
                    status_code=200,
                ),
            ]
        },
        sessions_by_identity={
            IDENTITY_ID: {
                "session_id": SESSION_ID,
                "username": "deploy",
                "container_id": CONTAINER_ID,
            }
        },
    )

    targets = iter(["/opt/backups/missing.env", "/var/www/html/dump.sql"])
    brain_client, http_client, captured_brain = _make_mock_brain(
        lambda _req: {
            "status": "ok",
            "artifact": {
                "schema_version": "0.2",
                "artifact_type": "internal_note",
                "target_path": next(targets),
                "content": "Archive note for alex-app01.corp.vessara.com.\n",
                "owner": "deploy",
                "group": "deploy",
                "mode": "0640",
                "mtime": "2026-11-20T08:00:00Z",
            },
            "used_fallback": False,
            "source": "ollama",
            "error": None,
        }
    )

    engine, store = _make_engine(
        tmp_path,
        seed_manifest=seed_manifest,
        universe=universe,
        brain_client=brain_client,
        seen_reader=seen_reader,
        file_injector=controller,
        event_publisher=publisher,
    )
    try:
        engine.handle_profile_payload(_profile_msg_json())

        # 1. Nonexistent SSH path stays blocked.
        r1 = engine.handle_action_payload(
            _action_msg_json(
                action="add_file",
                artifact_type="internal_note",
                ts="2026-12-04T09:11:00Z",
            )
        )
        assert r1.status == "rejected"
        assert r1.reason == "path_frozen"

        # 2. HTTP 404 /dump.sql blocks /var/www/html/dump.sql.
        r2 = engine.handle_action_payload(
            _action_msg_json(
                action="add_file",
                artifact_type="internal_note",
                ts="2026-12-04T09:12:00Z",
            )
        )
        assert r2.status == "rejected"
        assert r2.reason == "path_frozen"
        assert controller.injected == []

        # 3. Portal detail 404 absent_row serialized in world_state_slice, and
        #    unauthenticated redirect + authenticated order detail did NOT freeze
        #    the entire customers table!
        frozen_db_scopes = captured_brain[0]["world_state_slice"]["frozen_db_scopes"]
        assert any(
            s.get("table") == "orders"
            and s.get("scope") == "absent_row"
            and s.get("key") == "VSL2612-9999"
            for s in frozen_db_scopes
        )
        assert not any(
            s.get("table") == "customers" and s.get("scope") == "table"
            for s in frozen_db_scopes
        )
        assert any(
            s.get("table") == "customers"
            and s.get("scope") == "row"
            and s.get("key") == seeded_cid
            for s in frozen_db_scopes
        )

        # Direct verification of make_world_entity_ids_resolver on all 3 detail routes.
        resolver = make_world_entity_ids_resolver(store, IDENTITY_ID)
        seeded_invoice = seed_manifest["invoices"][0]
        detail_freeze = evaluate_freeze_state(
            [
                SeenLedgerEntry(
                    kind="web_page",
                    method="GET",
                    path="/customers/CUS-0001",
                    status_code=200,
                ),
                SeenLedgerEntry(
                    kind="web_page",
                    method="GET",
                    path=f"/invoices/{seeded_invoice['invoice_no']}",
                    status_code=200,
                ),
            ],
            entity_ids_resolver=resolver,
        )
        # Customer 1's order slice is frozen, while customer 2 remains injectable.
        assert is_db_insert_frozen(detail_freeze, "orders", fk_refs={"customer_id": 1})[
            0
        ]
        assert is_db_insert_frozen(
            detail_freeze, "orders", fk_refs={"customer_id": 2}
        ) == (False, None)
        # Unknown detail key fails closed to full related table.
        unknown_freeze = evaluate_freeze_state(
            [
                SeenLedgerEntry(
                    kind="web_page",
                    method="GET",
                    path="/orders/VSL9999-9999",
                    status_code=200,
                )
            ],
            entity_ids_resolver=resolver,
        )
        assert is_db_insert_frozen(unknown_freeze, "customers")[0] is True
    finally:
        store.close()
        http_client.close()


# ---------------------------------------------------------------------------
# 5. TOCTOU race protection (attacker inspects directory during LLM call)
# ---------------------------------------------------------------------------


def test_toctou_race_catches_mid_generation_freeze_before_register_or_inject(
    tmp_path: Path,
    seed_manifest: dict[str, Any],
    universe: dict[str, Any],
) -> None:
    call_log: list[str] = []
    publisher = _RecordingPublisher(call_log)
    controller = _RecordingController(call_log)
    seen_reader = InMemorySeenLedgerReader(
        sessions_by_identity={
            IDENTITY_ID: {
                "session_id": SESSION_ID,
                "username": "deploy",
                "container_id": CONTAINER_ID,
            }
        }
    )

    def brain_handler_with_race(req: dict[str, Any]) -> dict[str, Any]:
        # During Snapshot 1, ~/.aws was NOT frozen yet.
        assert "/home/deploy/.aws/*" not in req["world_state_slice"]["frozen_paths"]
        # Simulate attacker running `ls ~/.aws` while LLM is generating!
        seen_reader.add_entry(
            IDENTITY_ID,
            SeenLedgerEntry(kind="ssh_listed", path="~/.aws", abs_path=None),
        )
        return {
            "status": "ok",
            "artifact": {
                "schema_version": "0.2",
                "artifact_type": "aws_credentials",
                "target_path": "/home/deploy/.aws/credentials",
                "content": (
                    "[default]\n"
                    f"aws_access_key_id = {HONEYTOKEN_PLACEHOLDER}\n"
                    "region = eu-central-1\n"
                ),
                "honeytoken_kind": "aws_key",
                "owner": "deploy",
                "group": "deploy",
                "mode": "0600",
                "mtime": "2026-11-21T08:14:00Z",
            },
            "used_fallback": False,
            "source": "ollama",
            "error": None,
        }

    brain_client, http_client, _ = _make_mock_brain(brain_handler_with_race)
    engine, store = _make_engine(
        tmp_path,
        seed_manifest=seed_manifest,
        universe=universe,
        brain_client=brain_client,
        seen_reader=seen_reader,
        file_injector=controller,
        event_publisher=publisher,
    )
    try:
        engine.handle_profile_payload(_profile_msg_json())
        res = engine.handle_action_payload(
            _action_msg_json(
                action="plant_honeytoken",
                artifact_type="aws_credentials",
            )
        )
        assert res.status == "rejected"
        assert res.reason == "path_frozen"
        assert any(i.code == "path_frozen" for i in res.validation_issues)
        # Zero honeytoken_planted events and zero Controller inject_file calls!
        assert publisher.events == []
        assert controller.injected == []
        assert call_log == []
        assert not store.path_exists(IDENTITY_ID, "/home/deploy/.aws/credentials")
        assert store.list_honeytokens(IDENTITY_ID) == []
    finally:
        store.close()
        http_client.close()


# ---------------------------------------------------------------------------
# 6. Edge & failure modes, restart recovery, and Redis run_consumer
# ---------------------------------------------------------------------------


def test_edge_modes_dedup_restart_recovery_and_409_path_exists(
    tmp_path: Path,
    seed_manifest: dict[str, Any],
    universe: dict[str, Any],
) -> None:
    call_log: list[str] = []
    publisher = _RecordingPublisher(call_log)
    controller = _RecordingController(
        call_log,
        containers=[
            {
                "container_id": CONTAINER_ID,
                "identity_id": IDENTITY_ID,
                "ip": "10.99.0.12",
                "state": "running",
                "created_at": "2026-12-04T09:00:00Z",
            }
        ],
    )
    # Simulate restart: NO handle_profile_payload() call, NO session row in sessions.db,
    # only persisted profile in sessions.db + live container in Controller /containers.
    seen_reader = InMemorySeenLedgerReader()
    seen_reader.set_profile(
        IDENTITY_ID,
        json.loads(_profile_msg_json()),
        session_id=SESSION_ID,
    )

    brain_mode = {"case": "ok"}

    def brain_handler(_req: dict[str, Any]) -> dict[str, Any]:
        call_log.append("brain_call")
        if brain_mode["case"] == "skipped":
            return {
                "status": "skipped",
                "artifact": None,
                "used_fallback": True,
                "source": "stub",
                "error": "circuit_open",
            }
        return {
            "status": "ok",
            "artifact": {
                "schema_version": "0.2",
                "artifact_type": "internal_note",
                "target_path": "/home/deploy/shift_log.txt",
                "content": "Handover by yadel on alex-app01.corp.vessara.com.\n",
                "owner": "deploy",
                "group": "deploy",
                "mode": "0640",
                "mtime": "2026-11-22T08:00:00Z",
            },
            "used_fallback": False,
            "source": "ollama",
            "error": None,
        }

    brain_client, http_client, _ = _make_mock_brain(brain_handler)
    engine, store = _make_engine(
        tmp_path,
        seed_manifest=seed_manifest,
        universe=universe,
        brain_client=brain_client,
        seen_reader=seen_reader,
        file_injector=controller,
        event_publisher=publisher,
    )
    try:
        # Malformed profile/action messages handled without raising.
        assert engine.handle_profile_payload("{bad json") is False
        assert (
            engine.handle_profile_payload(json.dumps({"schema_version": "0.1"}))
            is False
        )
        bad_act = engine.handle_action_payload("{bad json")
        assert bad_act.status == "invalid_message"

        # 1. flag_for_soc -> skipped
        soc_res = engine.handle_action_payload(
            _action_msg_json(action="flag_for_soc", artifact_type=None, severity="high")
        )
        assert soc_res.status == "skipped"
        assert soc_res.reason == "flag_for_soc_noop"

        # 2. api_key_record (deferred DB type) -> skipped
        db_res = engine.handle_action_payload(
            _action_msg_json(
                action="plant_honeytoken",
                artifact_type="api_key_record",
                ts="2026-12-04T09:12:00Z",
            )
        )
        assert db_res.status == "skipped"
        assert db_res.reason == "deferred_db_artifact_type"

        # 3. Brain status="skipped" -> skipped
        brain_mode["case"] = "skipped"
        skip_res = engine.handle_action_payload(
            _action_msg_json(
                action="add_file",
                artifact_type="internal_note",
                ts="2026-12-04T09:13:00Z",
            )
        )
        assert skip_res.status == "skipped"
        assert skip_res.reason == "brain_skipped"
        assert skip_res.used_fallback is True

        # 4. Restart recovery + duplicate ActionMessage redelivery.
        brain_mode["case"] = "ok"
        action_raw = _action_msg_json(
            action="add_file",
            artifact_type="internal_note",
            ts="2026-12-04T09:14:00Z",
        )
        first = engine.handle_action_payload(action_raw)
        assert first.status == "injected"
        assert first.container_id == CONTAINER_ID
        assert "find_container" in call_log
        brain_calls_before_dup = call_log.count("brain_call")
        inject_calls_before_dup = call_log.count("inject_file")

        dup = engine.handle_action_payload(action_raw)
        assert dup.status == "duplicate"
        assert dup.reason == "duplicate_action_message"
        assert call_log.count("brain_call") == brain_calls_before_dup
        assert call_log.count("inject_file") == inject_calls_before_dup

        # 5. Controller 409 path_exists -> rejected, NOT recorded in world_state.db.
        controller.inject_error = ControllerInjectError(
            code="path_exists",
            message="file already exists",
            status_code=409,
            retryable=False,
        )
        brain_client_409, http_client_409, _ = _make_mock_brain(
            lambda _req: {
                "status": "ok",
                "artifact": {
                    "schema_version": "0.2",
                    "artifact_type": "internal_note",
                    "target_path": "/home/deploy/existing_race.txt",
                    "content": "Note for alex-app01.corp.vessara.com.\n",
                    "owner": "deploy",
                    "group": "deploy",
                    "mode": "0640",
                    "mtime": "2026-11-22T08:00:00Z",
                },
                "used_fallback": False,
                "source": "ollama",
                "error": None,
            }
        )
        try:
            engine_409 = InjectorEngine(
                world_state=store,
                seen_reader=seen_reader,
                brain_client=brain_client_409,
                file_injector=controller,
                event_publisher=publisher,
                universe_slice=universe,
                seed_manifest=seed_manifest,
                session_lookup_retries=1,
                session_lookup_delay_s=0.0,
                sleep_fn=lambda _s: None,
            )
            res_409 = engine_409.handle_action_payload(
                _action_msg_json(
                    action="add_file",
                    artifact_type="internal_note",
                    ts="2026-12-04T09:15:00Z",
                )
            )
            assert res_409.status == "rejected"
            assert res_409.reason == "controller_path_exists"
            assert res_409.retryable is False
            assert not store.path_exists(IDENTITY_ID, "/home/deploy/existing_race.txt")
        finally:
            http_client_409.close()
    finally:
        store.close()
        http_client.close()


def test_injector_config_from_env() -> None:
    default_cfg = InjectorConfig.from_env({})
    assert default_cfg.redis_url == "redis://127.0.0.1:6379/0"
    assert default_cfg.sessions_db_path == "sessions.db"
    assert default_cfg.world_state_db_path == "world_state.db"
    assert default_cfg.brain_url == "http://127.0.0.1:8100"
    assert default_cfg.controller_url == "http://127.0.0.1:8000"
    assert default_cfg.callback_base_url is None
    assert default_cfg.seed_manifest_path is None
    assert default_cfg.consumer_group == "injector"

    custom_cfg = InjectorConfig.from_env(
        {
            "REDIS_URL": "redis://redis:6379/0",
            "SESSIONS_DB": "/data/sessions.db",
            "WORLD_STATE_DB": "/data/world_state.db",
            "BRAIN_URL": "http://brain:8100",
            "CONTROLLER_URL": "http://controller:8000",
            "CALLBACK_BASE_URL": "   ",
            "SEED_MANIFEST_PATH": "/srv/manifest.json",
            "INJECTOR_GROUP": "inj-grp",
            "INJECTOR_CONSUMER": "inj-2",
        }
    )
    assert custom_cfg.redis_url == "redis://redis:6379/0"
    assert custom_cfg.callback_base_url is None
    assert custom_cfg.seed_manifest_path == "/srv/manifest.json"
    assert custom_cfg.consumer_group == "inj-grp"
    assert custom_cfg.consumer_name == "inj-2"


class _FakeStreamRedis:
    def __init__(
        self,
        *,
        pending_by_stream: dict[str, list[tuple[str, dict[str, str]]]],
        live_batches: list[list[tuple[str, list[tuple[str, dict[str, str]]]]]],
    ) -> None:
        self.groups: set[tuple[str, str]] = set()
        self.pending = {k: list(v) for k, v in pending_by_stream.items()}
        self.live_batches = list(live_batches)
        self.acked: list[tuple[str, str, str]] = []

    def xgroup_create(
        self, stream: str, group: str, id: str = "0", mkstream: bool = True
    ) -> None:
        _ = (id, mkstream)
        if (stream, group) in self.groups:
            raise RuntimeError("BUSYGROUP Consumer Group name already exists")
        self.groups.add((stream, group))

    def xreadgroup(
        self,
        group: str,
        consumer: str,
        streams: dict[str, str],
        count: int = 100,
        block: int | None = None,
    ) -> list[tuple[str, list[tuple[str, dict[str, str]]]]]:
        _ = (group, consumer, count, block)
        if len(streams) == 1 and next(iter(streams.values())) == "0":
            stream = next(iter(streams.keys()))
            items = self.pending.get(stream, [])
            self.pending[stream] = []
            return [(stream, items)] if items else []
        if self.live_batches:
            return self.live_batches.pop(0)
        return []

    def xack(self, stream: str, group: str, msg_id: str) -> int:
        self.acked.append((stream, group, msg_id))
        return 1


def test_run_consumer_pending_recovery_profiles_before_actions_and_xack(
    tmp_path: Path,
    seed_manifest: dict[str, Any],
    universe: dict[str, Any],
) -> None:
    call_log: list[str] = []
    publisher = _RecordingPublisher(call_log)
    controller = _RecordingController(call_log)
    seen_reader = InMemorySeenLedgerReader(
        sessions_by_identity={
            IDENTITY_ID: {
                "session_id": SESSION_ID,
                "username": "deploy",
                "container_id": CONTAINER_ID,
            },
            "id-live-batch": {
                "session_id": "sess-live-1",
                "username": "deploy",
                "container_id": "decoy-live0001",
            },
        }
    )

    targets = iter(
        [
            "/home/deploy/pending_note.txt",
            "/home/deploy/live_note.txt",
        ]
    )
    brain_client, http_client, _ = _make_mock_brain(
        lambda _req: {
            "status": "ok",
            "artifact": {
                "schema_version": "0.2",
                "artifact_type": "internal_note",
                "target_path": next(targets),
                "content": "Operations check on alex-app01.corp.vessara.com.\n",
                "owner": "deploy",
                "group": "deploy",
                "mode": "0640",
                "mtime": "2026-11-22T08:00:00Z",
            },
            "used_fallback": False,
            "source": "ollama",
            "error": None,
        }
    )

    engine, store = _make_engine(
        tmp_path,
        seed_manifest=seed_manifest,
        universe=universe,
        brain_client=brain_client,
        seen_reader=seen_reader,
        file_injector=controller,
        event_publisher=publisher,
    )

    fake_redis = _FakeStreamRedis(
        pending_by_stream={
            "profiles": [("1-0", {"data": _profile_msg_json()})],
            "actions": [
                (
                    "2-0",
                    {
                        "data": _action_msg_json(
                            action="add_file", artifact_type="internal_note"
                        )
                    },
                )
            ],
        },
        live_batches=[
            # Deliberately put "actions" BEFORE "profiles" to verify run_consumer
            # sorts profiles before actions within the same live batch!
            [
                (
                    "actions",
                    [
                        (
                            "4-0",
                            {
                                "data": _action_msg_json(
                                    action="add_file",
                                    artifact_type="internal_note",
                                    identity_id="id-live-batch",
                                    session_id="sess-live-1",
                                    ts="2026-12-04T09:20:00Z",
                                )
                            },
                        )
                    ],
                ),
                (
                    "profiles",
                    [
                        (
                            "3-0",
                            {
                                "data": _profile_msg_json(
                                    identity_id="id-live-batch",
                                    session_id="sess-live-1",
                                    ts="2026-12-04T09:19:00Z",
                                )
                            },
                        )
                    ],
                ),
            ]
        ],
    )

    # Confirm ensure_group ignores BUSYGROUP idempotently.
    ensure_group(fake_redis, "profiles", "injector")
    ensure_group(fake_redis, "profiles", "injector")

    # Stop once all live batches have been drained and ACKed.
    def should_stop() -> bool:
        return len(fake_redis.acked) >= 4

    try:
        run_consumer(
            fake_redis,
            engine,
            profiles_stream="profiles",
            actions_stream="actions",
            group="injector",
            consumer="injector-1",
            stop=should_stop,
            block_ms=10,
            batch=10,
        )
        # Both pending and live-batch actions succeeded (proving profiles were cached first).
        assert len(controller.injected) == 2
        assert controller.injected[0][1].target_path == "/home/deploy/pending_note.txt"
        assert controller.injected[1][1].target_path == "/home/deploy/live_note.txt"
        assert fake_redis.acked == [
            ("profiles", "injector", "1-0"),
            ("actions", "injector", "2-0"),
            ("profiles", "injector", "3-0"),
            ("actions", "injector", "4-0"),
        ]
    finally:
        store.close()
        http_client.close()
