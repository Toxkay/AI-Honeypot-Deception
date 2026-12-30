"""Unit tests for Phase 3 Milestone 3: 0750 parent traversal guard,
ZFS overlay diff classifier, and live Controller/Brain smoke CLI.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import httpx
import pytest

from decoy.image.build_seed import build_seed_manifest
from decoy.injector import (
    HONEYTOKEN_PLACEHOLDER,
    BrainArtifactClient,
    FileArtifactProposal,
    InjectFileResult,
    InjectorEngine,
    InMemorySeenLedgerReader,
    run_smoke_test,
)
from decoy.injector import smoke as smoke_mod
from decoy.state import (
    DEFAULT_ROOTFS_MANIFEST_PATH,
    WorldStateStore,
    classify_zfs_diff,
)
from decoy.universe.context import build_universe_slice

IDENTITY_ID = "id-4a91f20c3b8e1104"
SESSION_ID = "sess-20261204-0001"
CONTAINER_ID = "decoy-a1b2c3d4"


@pytest.fixture(scope="module")
def seed_manifest() -> dict[str, Any]:
    return build_seed_manifest()


@pytest.fixture(scope="module")
def universe() -> dict[str, Any]:
    return build_universe_slice()


class _RecordingPublisher:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def publish_event(self, event: Mapping[str, Any]) -> None:
        self.events.append(dict(event))


class _RecordingController:
    def __init__(self) -> None:
        self.injected: list[tuple[str, FileArtifactProposal]] = []

    def inject_file(
        self, container_id: str, proposal: FileArtifactProposal
    ) -> InjectFileResult:
        self.injected.append((container_id, proposal))
        return InjectFileResult(ok=True, path=proposal.target_path, mtime_set=True)


def _profile_msg_json() -> str:
    return json.dumps(
        {
            "schema_version": "0.2",
            "session_id": SESSION_ID,
            "identity_id": IDENTITY_ID,
            "ts": "2026-12-04T09:10:00Z",
            "profile": {
                "schema_version": "0.2",
                "actor_type": "human",
                "goal": "data_theft",
                "target_keywords": ["exports", "billing"],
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
    artifact_type: str = "customer_invoice_export",
    ts: str = "2026-12-04T09:11:00Z",
) -> str:
    return json.dumps(
        {
            "schema_version": "0.2",
            "session_id": SESSION_ID,
            "identity_id": IDENTITY_ID,
            "ts": ts,
            "proposal": {
                "schema_version": "0.2",
                "action": action,
                "rationale": "Attacker browsed exports and billing.",
                "severity": None,
                "artifact_type": artifact_type,
            },
        }
    )


# ---------------------------------------------------------------------------
# 1. Shared-root 0750 parent-directory traversal guard
# ---------------------------------------------------------------------------


def test_shared_parent_traversal_guard_sets_group_for_readable_non_home_only(
    tmp_path: Path,
    seed_manifest: dict[str, Any],
    universe: dict[str, Any],
) -> None:
    artifacts = iter(
        [
            # 1. Shared-root readable artifact (/srv/exports/...) -> group becomes deploy!
            {
                "schema_version": "0.2",
                "artifact_type": "customer_invoice_export",
                "target_path": "/srv/exports/customer_billing_summary_2026_11.csv",
                "content": (
                    "customer_code,customer_name,tier,currency,billing_period\n"
                    "CUS-0001,Nileweave Textiles,gold,USD,2026-11\n"
                ),
                "owner": "backup",
                "group": "backup",
                "mode": "0644",
                "mtime": "2026-12-01T06:20:00Z",
                "referenced_entities": {
                    "staff_usernames": [],
                    "customer_codes": ["CUS-0001"],
                    "project_codes": [],
                    "hosts": [],
                },
            },
            # 2. Owner-only 0600 file outside /home/ -> keeps original group ("backup").
            {
                "schema_version": "0.2",
                "artifact_type": "env_backup",
                "target_path": "/opt/backups/secret.env",
                "content": "HOST=alex-app01.corp.vessara.com\nSYNC_MODE=mirror\n",
                "owner": "backup",
                "group": "backup",
                "mode": "0600",
                "mtime": "2026-11-29T06:12:00Z",
            },
            # 3. File inside /home/<other_user>/ -> keeps original group ("backup").
            {
                "schema_version": "0.2",
                "artifact_type": "internal_note",
                "target_path": "/home/backup/export_notes.txt",
                "content": "Nightly archive note for alex-bak01.corp.vessara.com.\n",
                "owner": "backup",
                "group": "backup",
                "mode": "0644",
                "mtime": "2026-11-29T06:12:00Z",
            },
        ]
    )

    def brain_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "status": "ok",
                "artifact": next(artifacts),
                "used_fallback": False,
                "source": "stub",
                "error": None,
            },
        )

    http_client = httpx.Client(transport=httpx.MockTransport(brain_handler))
    brain_client = BrainArtifactClient("http://brain.local:8100", client=http_client)
    controller = _RecordingController()
    publisher = _RecordingPublisher()
    seen_reader = InMemorySeenLedgerReader(
        sessions_by_identity={
            IDENTITY_ID: {
                "session_id": SESSION_ID,
                "username": "deploy",
                "container_id": CONTAINER_ID,
            }
        }
    )

    with WorldStateStore(tmp_path / "world_state.db") as store:
        try:
            engine = InjectorEngine(
                world_state=store,
                seen_reader=seen_reader,
                brain_client=brain_client,
                file_injector=controller,
                event_publisher=publisher,
                universe_slice=universe,
                seed_manifest=seed_manifest,
                session_lookup_retries=1,
                session_lookup_delay_s=0.0,
                sleep_fn=lambda _s: None,
            )
            assert engine.handle_profile_payload(_profile_msg_json()) is True

            r1 = engine.handle_action_payload(
                _action_msg_json(
                    artifact_type="customer_invoice_export",
                    ts="2026-12-04T09:11:00Z",
                )
            )
            assert r1.status == "injected"

            r2 = engine.handle_action_payload(
                _action_msg_json(
                    artifact_type="env_backup",
                    ts="2026-12-04T09:12:00Z",
                )
            )
            assert r2.status == "injected"

            r3 = engine.handle_action_payload(
                _action_msg_json(
                    artifact_type="internal_note",
                    ts="2026-12-04T09:13:00Z",
                )
            )
            assert r3.status == "injected"

            assert len(controller.injected) == 3

            # 1. /srv/exports/... -> owner=backup, group=deploy, mode=0644
            _, p1 = controller.injected[0]
            assert p1.target_path == "/srv/exports/customer_billing_summary_2026_11.csv"
            assert p1.owner == "backup"
            assert p1.group == "deploy"
            assert p1.mode == "0644"
            rec1 = store.get_file(
                IDENTITY_ID, "/srv/exports/customer_billing_summary_2026_11.csv"
            )
            assert rec1 is not None
            assert rec1["owner"] == "backup"
            assert rec1["group_name"] == "deploy"

            # 2. /opt/backups/secret.env (0600) -> untouched backup:backup
            _, p2 = controller.injected[1]
            assert p2.owner == "backup"
            assert p2.group == "backup"
            assert p2.mode == "0600"

            # 3. /home/backup/export_notes.txt -> untouched backup:backup
            _, p3 = controller.injected[2]
            assert p3.owner == "backup"
            assert p3.group == "backup"
            assert p3.mode == "0644"
        finally:
            http_client.close()


# ---------------------------------------------------------------------------
# 2. Read-only ZFS overlay diff classifier
# ---------------------------------------------------------------------------


def test_classify_zfs_diff_separates_injected_from_attacker_and_tampering(
    tmp_path: Path,
    seed_manifest: dict[str, Any],
) -> None:
    with WorldStateStore(tmp_path / "world_state.db") as store:
        store.init_world(
            IDENTITY_ID,
            container_id=CONTAINER_ID,
            login_user="deploy",
            last_sync_at=seed_manifest["last_sync_at"],
            source_host=seed_manifest["source_host"],
            seed_manifest=seed_manifest,
            rootfs_manifest=DEFAULT_ROOTFS_MANIFEST_PATH,
        )
        store.record_injected_file(
            IDENTITY_ID,
            path="/home/deploy/.aws/credentials",
            owner="deploy",
            group_name="deploy",
            mode="0600",
            mtime="2026-11-21T08:14:00Z",
            content="[default]\naws_access_key_id = VSLK7QXM2LDN4VPR8TJC\n",
        )
        store.record_injected_file(
            IDENTITY_ID,
            path="/srv/exports/customer_billing_summary_2026_11.csv",
            owner="backup",
            group_name="deploy",
            mode="0644",
            mtime="2026-12-01T06:20:00Z",
            content="customer_code,tier\nCUS-0001,gold\n",
        )
        store.record_injected_file(
            IDENTITY_ID,
            path="/opt/backups/deleted_bait.env",
            owner="deploy",
            group_name="deploy",
            mode="0600",
            mtime="2026-11-29T06:12:00Z",
            content="HOST=alex-app01.corp.vessara.com\n",
        )

        # Verify WorldStateStore.list_files works for both all and filtered sources.
        all_files = store.list_files(IDENTITY_ID)
        injected_only = store.list_files(IDENTITY_ID, source="injected")
        assert len(injected_only) == 3
        assert len(all_files) > len(injected_only)

        diff_payload = {
            "method": "zfs_diff",
            "truncated": False,
            "entries": [
                # Injector-created parent dirs & files
                {
                    "change": "added",
                    "type": "dir",
                    "path": "/home/deploy/.aws",
                    "ts": "2026-12-04T09:11:00+00:00",
                },
                {
                    "change": "added",
                    "type": "file",
                    "path": "/home/deploy/.aws/credentials",
                    "ts": "2026-12-04T09:11:00+00:00",
                },
                {
                    "change": "added",
                    "type": "dir",
                    "path": "/srv/exports",
                    "ts": "2026-12-04T09:12:00+00:00",
                },
                {
                    "change": "added",
                    "type": "file",
                    "path": "/srv/exports/customer_billing_summary_2026_11.csv",
                    "ts": "2026-12-04T09:12:00+00:00",
                },
                # Top-level dirs must NEVER be swallowed into injected_entries
                {
                    "change": "added",
                    "type": "dir",
                    "path": "/tmp",
                    "ts": "2026-12-04T09:12:30+00:00",
                },
                {
                    "change": "added",
                    "type": "dir",
                    "path": "/home/deploy",
                    "ts": "2026-12-04T09:12:35+00:00",
                },
                # Attacker activity: uploaded script + modified baseline history
                {
                    "change": "added",
                    "type": "file",
                    "path": "/tmp/linpeas.sh",
                    "ts": "2026-12-04T09:13:00+00:00",
                },
                {
                    "change": "modified",
                    "type": "file",
                    "path": "/home/deploy/.bash_history",
                    "ts": "2026-12-04T09:13:10+00:00",
                },
                # Attacker modified injected bait file -> modification surfaces in attacker_entries
                {
                    "change": "modified",
                    "type": "file",
                    "path": "/home/deploy/.aws/credentials",
                    "ts": "2026-12-04T09:14:00+00:00",
                },
                # Injected bait later deleted by attacker -> BOTH add and delete surface in attacker_entries
                {
                    "change": "+",
                    "type": "file",
                    "path": "/opt/backups/deleted_bait.env",
                    "ts": "2026-12-04T09:15:00+00:00",
                },
                {
                    "change": "-",
                    "type": "file",
                    "path": "/opt/backups/deleted_bait.env",
                    "ts": "2026-12-04T09:16:00+00:00",
                },
            ],
        }

        classified = classify_zfs_diff(diff_payload, store, IDENTITY_ID)
        assert classified["method"] == "zfs_diff"
        assert classified["truncated"] is False

        injected_paths = [e["path"] for e in classified["injected_entries"]]
        assert injected_paths == [
            "/home/deploy/.aws",
            "/home/deploy/.aws/credentials",
            "/srv/exports",
            "/srv/exports/customer_billing_summary_2026_11.csv",
        ]

        attacker_pairs = [
            (e["change"], e["path"]) for e in classified["attacker_entries"]
        ]
        assert attacker_pairs == [
            ("added", "/tmp"),
            ("added", "/home/deploy"),
            ("added", "/tmp/linpeas.sh"),
            ("modified", "/home/deploy/.bash_history"),
            ("modified", "/home/deploy/.aws/credentials"),
            ("+", "/opt/backups/deleted_bait.env"),
            ("-", "/opt/backups/deleted_bait.env"),
        ]


# ---------------------------------------------------------------------------
# 3. Live Controller / Brain Smoke-Test CLI
# ---------------------------------------------------------------------------


def test_smoke_allocate_with_brain_verifies_409_and_destroys_ephemeral(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    events_log: list[str] = []
    planted_paths: set[str] = set()

    def controller_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/allocate":
            events_log.append("allocate")
            return httpx.Response(
                200,
                json={
                    "container_id": "decoy-smoke001",
                    "ip": "10.99.0.50",
                    "ssh_port": 22,
                    "reused": False,
                },
            )
        if (
            request.method == "POST"
            and request.url.path == "/containers/decoy-smoke001/inject"
        ):
            body = json.loads(request.content.decode("utf-8"))
            path = body["path"]
            events_log.append(f"inject:{path}")
            if path in planted_paths:
                return httpx.Response(
                    409,
                    json={
                        "error": {
                            "code": "path_exists",
                            "message": f"{path} already exists",
                            "retryable": False,
                        }
                    },
                )
            planted_paths.add(path)
            return httpx.Response(
                200,
                json={"ok": True, "path": path, "mtime_set": True},
            )
        if (
            request.method == "DELETE"
            and request.url.path == "/containers/decoy-smoke001"
        ):
            events_log.append("destroy")
            return httpx.Response(
                200,
                json={"destroyed": True, "diff_saved": True},
            )
        raise AssertionError(
            f"unexpected controller request: {request.method} {request.url}"
        )

    def brain_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/generate-artifact"
        events_log.append("brain")
        return httpx.Response(
            200,
            json={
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
                "used_fallback": True,
                "source": "stub",
                "error": None,
            },
        )

    ctrl_client = httpx.Client(transport=httpx.MockTransport(controller_handler))
    brain_client = httpx.Client(transport=httpx.MockTransport(brain_handler))
    try:
        report = run_smoke_test(
            controller_url="http://controller.local:8000",
            brain_url="http://brain.local:8100",
            allocate=True,
            use_brain=True,
            controller_http_client=ctrl_client,
            brain_http_client=brain_client,
        )
        assert report.ok is True
        assert report.container_id == "decoy-smoke001"
        assert report.allocated_ephemeral is True
        assert report.target_path == "/home/deploy/.aws/credentials"
        assert report.token_id is not None
        assert report.duplicate_blocked_409 is True
        assert report.used_brain is True
        assert report.destroyed_ephemeral is True
        assert events_log == [
            "allocate",
            "brain",
            "inject:/home/deploy/.aws/credentials",
            "inject:/home/deploy/.aws/credentials",
            "destroy",
        ]

        # Exercise smoke.main() CLI wrapper returning 0 and emitting JSON.
        planted_paths.clear()
        orig_run = smoke_mod.run_smoke_test

        def _patched_run(**kwargs: Any):
            return orig_run(
                **kwargs,
                controller_http_client=ctrl_client,
                brain_http_client=brain_client,
            )

        monkeypatch.setattr(smoke_mod, "run_smoke_test", _patched_run)
        rc = smoke_mod.main(["--allocate"])
        assert rc == 0
        cli_out = json.loads(capsys.readouterr().out)
        assert cli_out["ok"] is True
        assert cli_out["duplicate_blocked_409"] is True
        assert cli_out["destroyed_ephemeral"] is True
    finally:
        ctrl_client.close()
        brain_client.close()


def test_smoke_existing_container_no_brain_and_error_cleanup_guarantee() -> None:
    # 1. Existing container + --no-brain: no allocate, no brain, no DELETE.
    seen_paths: set[str] = set()
    called_methods: list[tuple[str, str]] = []

    def existing_handler(request: httpx.Request) -> httpx.Response:
        called_methods.append((request.method, request.url.path))
        body = json.loads(request.content.decode("utf-8"))
        path = body["path"]
        if path in seen_paths:
            return httpx.Response(
                409,
                json={
                    "error": {
                        "code": "path_exists",
                        "message": "exists",
                        "retryable": False,
                    }
                },
            )
        seen_paths.add(path)
        return httpx.Response(200, json={"ok": True, "path": path, "mtime_set": True})

    ctrl_existing = httpx.Client(transport=httpx.MockTransport(existing_handler))
    try:
        rep = run_smoke_test(
            container_id="decoy-existing",
            use_brain=False,
            controller_http_client=ctrl_existing,
        )
        assert rep.ok is True
        assert rep.container_id == "decoy-existing"
        assert rep.allocated_ephemeral is False
        assert rep.destroyed_ephemeral is False
        assert rep.used_brain is False
        assert rep.token_id is None
        assert rep.duplicate_blocked_409 is True
        assert rep.target_path == "/tmp/vessara_sync_smoke.txt"
        assert called_methods == [
            ("POST", "/containers/decoy-existing/inject"),
            ("POST", "/containers/decoy-existing/inject"),
        ]
    finally:
        ctrl_existing.close()

    # 2. Cleanup guarantee: even when inject fails with 502, allocate=True still calls DELETE!
    cleanup_calls: list[tuple[str, str]] = []

    def failing_inject_handler(request: httpx.Request) -> httpx.Response:
        cleanup_calls.append((request.method, request.url.path))
        if request.method == "POST" and request.url.path == "/allocate":
            return httpx.Response(
                200,
                json={
                    "container_id": "decoy-ephemeral9",
                    "ip": "10.99.0.55",
                    "ssh_port": 22,
                    "reused": False,
                },
            )
        if request.method == "POST" and request.url.path.endswith("/inject"):
            return httpx.Response(
                502,
                json={
                    "error": {
                        "code": "inject_failed",
                        "message": "incus file push failed",
                        "retryable": True,
                    }
                },
            )
        if (
            request.method == "DELETE"
            and request.url.path == "/containers/decoy-ephemeral9"
        ):
            return httpx.Response(200, json={"destroyed": True, "diff_saved": True})
        raise AssertionError(f"unexpected request: {request.method} {request.url}")

    ctrl_fail = httpx.Client(transport=httpx.MockTransport(failing_inject_handler))
    try:
        rep_fail = run_smoke_test(
            allocate=True,
            use_brain=False,
            controller_http_client=ctrl_fail,
        )
        assert rep_fail.ok is False
        assert rep_fail.allocated_ephemeral is True
        assert rep_fail.destroyed_ephemeral is True
        assert rep_fail.duplicate_blocked_409 is False
        assert "inject_failed" in rep_fail.detail
        assert cleanup_calls == [
            ("POST", "/allocate"),
            ("POST", "/containers/decoy-ephemeral9/inject"),
            ("DELETE", "/containers/decoy-ephemeral9"),
        ]
    finally:
        ctrl_fail.close()

    # 3. Neither container_id nor allocate=True raises ValueError.
    with pytest.raises(ValueError, match="container_id or allocate=True"):
        run_smoke_test()
