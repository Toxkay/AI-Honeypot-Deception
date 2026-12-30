"""Phase 3 Milestone 4: Cross-service end-to-end integration suite & double demo rehearsal.

Verifies live code-to-code interoperability across all 5 components in-process
(zero network, zero Docker/Incus daemon, zero GPU, LLM_PROVIDER=stub):
1. All 11 ``brain/fallback_artifacts.json`` entries through Decoy validator & honeytokens.
2. All 9 Flask portal pages + 4 non-page endpoints -> ``observability`` ``seen_ledger`` -> freeze.
3. Full Semester 1 demo story rehearsed twice back-to-back across Registry, Controller,
   Observability, Brain, and Decoy Injector.
4. Real FastAPI ``run_smoke_test(allocate=True, use_brain=True)`` verification.
"""

from __future__ import annotations

import base64
import json
import posixpath
import sqlite3
import threading
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from brain import events as brain_events
from brain.api import create_app as create_brain_app
from brain.contracts import ActionMessage, ActionType, ArtifactType, ProposedAction
from brain.state import BrainEngine
from common.events import Door, Event, EventType
from controller.app.errors import BackendError
from controller.app.main import create_app as create_controller_app
from controller.app.models import (
    AllocateResponse,
    ContainerSummary,
    Credential,
    DestroyResponse,
    InjectRequest,
    InjectResponse,
    ListContainersResponse,
    ReportResponse,
    Resources,
)
from controller.app.paths import validate_path as controller_validate_path
from decoy.image.build_seed import build_seed, build_seed_manifest
from decoy.injector import (
    HONEYTOKEN_PLACEHOLDER,
    BrainArtifactClient,
    ControllerInjectError,
    FileArtifactProposal,
    HttpControllerInjectorClient,
    InjectFileResult,
    InjectorEngine,
    SqliteSeenLedgerReader,
    evaluate_freeze_state,
    is_db_insert_frozen,
    is_file_path_frozen,
    make_world_entity_ids_resolver,
    parse_brain_v02_artifact,
    plant_file_honeytoken,
    run_smoke_test,
    validate_file_proposal,
)
from decoy.state import (
    DEFAULT_ROOTFS_MANIFEST_PATH,
    WorldStateStore,
    classify_zfs_diff,
)
from decoy.universe.context import build_universe_slice
from observability import db as obs_db
from observability import ingest as obs_ingest
from observability import labeller as obs_labeller
from registry.main import create_app as create_registry_app

REPO_ROOT = Path(__file__).resolve().parents[2]
FALLBACK_ARTIFACTS_PATH = REPO_ROOT / "brain" / "fallback_artifacts.json"
GATE_YAML_PATH = REPO_ROOT / "edge" / "gate.yaml"
TEST_ADMIN_PASSWORD = "test-admin-bait-pw"


# ---------------------------------------------------------------------------
# Helpers: FastAPI TestClient <-> httpx.Client bridge & tmp_path Controller backend
# ---------------------------------------------------------------------------


class _TestClientTransport(httpx.BaseTransport):
    """Bridge synchronous ``httpx.Client`` requests directly to a FastAPI ``TestClient``."""

    def __init__(self, test_client: TestClient) -> None:
        self._client = test_client

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        body = request.read()
        raw_target = request.url.raw_path.decode("ascii")
        resp = self._client.request(
            method=request.method,
            url=raw_target,
            headers=dict(request.headers),
            content=body,
        )
        return httpx.Response(
            status_code=resp.status_code,
            headers=list(resp.headers.multi_items()),
            content=resp.content,
            request=request,
        )


class _TmpFsControllerBackend:
    """In-process ``controller.app.backends.base.Backend`` backed by ``tmp_path``."""

    def __init__(self, sandbox_root: Path, *, on_inject_hook=None) -> None:
        self._sandbox_root = sandbox_root
        self._sandbox_root.mkdir(parents=True, exist_ok=True)
        self._rootfs_manifest = json.loads(
            DEFAULT_ROOTFS_MANIFEST_PATH.read_text(encoding="utf-8")
        )
        self._containers: dict[str, dict[str, Any]] = {}
        self._ip_counter = 10
        self._on_inject_hook = on_inject_hook

    def container_dir(self, container_id: str) -> Path:
        return self._sandbox_root / container_id

    def get_record(self, container_id: str) -> dict[str, Any]:
        return self._containers[container_id]

    def mark_destroying(self, container_id: str) -> None:
        if container_id in self._containers:
            self._containers[container_id]["state"] = "destroying"

    def allocate(
        self, identity_id: str, credentials: list[Credential] | None = None
    ) -> AllocateResponse:
        _ = credentials
        for rec in self._containers.values():
            if rec["identity_id"] == identity_id and rec["state"] == "running":
                return AllocateResponse(
                    container_id=rec["container_id"],
                    ip=rec["ip"],
                    ssh_port=22,
                    reused=True,
                )

        cid = f"decoy-{uuid.uuid4().hex[:8]}"
        ip = f"10.99.0.{self._ip_counter}"
        self._ip_counter += 1
        cdir = self.container_dir(cid)
        cdir.mkdir(parents=True, exist_ok=True)
        for base_root in ("home", "opt", "var/www", "srv", "tmp"):
            (cdir / base_root).mkdir(parents=True, exist_ok=True)

        # Materialize all 16 baseline rootfs files from rootfs_manifest.json.
        baseline_bytes: dict[str, bytes] = {}
        for entry in self._rootfs_manifest["files"]:
            dest = str(entry["dest"])
            src_path = REPO_ROOT / str(entry["src"])
            raw = src_path.read_bytes()
            disk_dest = cdir / dest.lstrip("/")
            disk_dest.parent.mkdir(parents=True, exist_ok=True)
            disk_dest.write_bytes(raw)
            baseline_bytes[dest] = raw

        self._containers[cid] = {
            "container_id": cid,
            "identity_id": identity_id,
            "ip": ip,
            "state": "running",
            "created_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "baseline_bytes": baseline_bytes,
            "injected_meta": {},
            "diff_entries": [],
        }
        return AllocateResponse(
            container_id=cid,
            ip=ip,
            ssh_port=22,
            reused=False,
        )

    def inject(self, container_id: str, req: InjectRequest) -> InjectResponse:
        rec = self._containers.get(container_id)
        if rec is None or rec["state"] != "running":
            raise BackendError("not_found", f"container {container_id} not found")

        path = controller_validate_path(req.path)
        cdir = self.container_dir(container_id)
        disk_path = cdir / path.lstrip("/")
        if disk_path.exists():
            raise BackendError("path_exists", f"{path} already exists")

        if self._on_inject_hook is not None:
            self._on_inject_hook(container_id, path, req)

        # Record any newly created missing parent directories (0750 semantics).
        missing_parents: list[str] = []
        cur = posixpath.dirname(path)
        while cur and cur != "/":
            if (cdir / cur.lstrip("/")).exists():
                break
            missing_parents.append(cur)
            cur = posixpath.dirname(cur)
        for parent in reversed(missing_parents):
            (cdir / parent.lstrip("/")).mkdir(parents=True, exist_ok=True)
            rec["diff_entries"].append(
                {
                    "change": "added",
                    "type": "dir",
                    "path": parent,
                    "ts": datetime.now(UTC).isoformat(),
                }
            )

        raw = base64.b64decode("".join(req.content_b64.split()), validate=True)
        disk_path.write_bytes(raw)
        rec["injected_meta"][path] = {
            "owner": req.owner,
            "group": req.group,
            "mode": req.mode,
            "mtime": req.mtime.isoformat() if req.mtime is not None else None,
            "size": len(raw),
        }
        rec["diff_entries"].append(
            {
                "change": "added",
                "type": "file",
                "path": path,
                "ts": datetime.now(UTC).isoformat(),
            }
        )
        return InjectResponse(
            ok=True,
            path=path,
            mtime_set=True if req.mtime is not None else None,
        )

    def report(self, container_id: str) -> ReportResponse:
        rec = self._containers.get(container_id)
        if rec is None:
            raise BackendError("not_found", f"container {container_id} not found")
        return ReportResponse(
            container_id=rec["container_id"],
            identity_id=rec["identity_id"],
            state=rec["state"],
            created_at=rec["created_at"],
            uptime_s=10,
            resources=Resources(),
        )

    def destroy(self, container_id: str) -> DestroyResponse:
        rec = self._containers.get(container_id)
        if rec is None:
            raise BackendError("not_found", f"container {container_id} not found")
        rec["state"] = "destroying"
        self._containers.pop(container_id, None)
        return DestroyResponse(destroyed=True, diff_saved=True)

    def list_containers(self) -> ListContainersResponse:
        return ListContainersResponse(
            containers=[
                ContainerSummary(
                    container_id=rec["container_id"],
                    identity_id=rec["identity_id"],
                    ip=rec["ip"],
                    state=rec["state"],
                    created_at=rec["created_at"],
                )
                for rec in self._containers.values()
            ]
        )


# ---------------------------------------------------------------------------
# 1. All 11 brain/fallback_artifacts.json parity guard
# ---------------------------------------------------------------------------


def test_all_11_brain_fallback_artifacts_pass_validator_and_honeytoken_pipeline(
    tmp_path: Path,
) -> None:
    fallbacks: dict[str, dict[str, dict[str, Any]]] = json.loads(
        FALLBACK_ARTIFACTS_PATH.read_text(encoding="utf-8")
    )
    seed_manifest = build_seed_manifest()
    universe = build_universe_slice()

    flat_entries: list[tuple[str, str, dict[str, Any]]] = [
        (artifact_type, variant, payload)
        for artifact_type, variants in fallbacks.items()
        for variant, payload in variants.items()
    ]
    assert len(flat_entries) == 11

    class _MemPublisher:
        def __init__(self) -> None:
            self.events: list[dict[str, Any]] = []

        def publish_event(self, event: Mapping[str, Any]) -> None:
            self.events.append(dict(event))

    class _MemInjector:
        def __init__(self) -> None:
            self.injected: list[tuple[str, FileArtifactProposal]] = []

        def inject_file(
            self, container_id: str, proposal: FileArtifactProposal
        ) -> InjectFileResult:
            self.injected.append((container_id, proposal))
            return InjectFileResult(ok=True, path=proposal.target_path, mtime_set=True)

    with WorldStateStore(tmp_path / "world_state.db") as store:
        for idx, (artifact_type, variant, payload) in enumerate(flat_entries, start=1):
            ident = f"id-fb-{idx:02d}-{artifact_type}-{variant}"
            store.init_world(
                ident,
                container_id=f"decoy-{idx:08x}",
                login_user="deploy",
                last_sync_at=seed_manifest["last_sync_at"],
                source_host=seed_manifest["source_host"],
                seed_manifest=seed_manifest,
                rootfs_manifest=DEFAULT_ROOTFS_MANIFEST_PATH,
            )

            proposal = parse_brain_v02_artifact(payload)
            val = validate_file_proposal(
                proposal,
                world_state=store,
                identity_id=ident,
                universe=universe,
            )
            assert val.ok is True, (
                f"fallback {artifact_type}.{variant} failed validation: {val.issues}"
            )

            if variant == "honeytoken":
                assert proposal.honeytoken_kind is not None
                pub = _MemPublisher()
                inj = _MemInjector()
                res = plant_file_honeytoken(
                    proposal,
                    identity_id=ident,
                    session_id=f"sess-fb-{idx:02d}",
                    world_state=store,
                    universe=universe,
                    freeze_state=evaluate_freeze_state([]),
                    event_publisher=pub,
                    file_injector=inj,
                )
                assert res.ok is True, (
                    f"honeytoken {artifact_type} failed: {res.error} {res.validation_issues}"
                )
                assert res.event is not None
                validated = Event.model_validate(res.event)
                assert validated.type == EventType.HONEYTOKEN_PLANTED
                assert len(inj.injected) == 1
                planted_content = inj.injected[0][1].content
                assert HONEYTOKEN_PLACEHOLDER not in planted_content
                assert planted_content != proposal.content


# ---------------------------------------------------------------------------
# 2. All 9 Flask portal pages + 4 non-page endpoints <-> seen_ledger <-> freeze
# ---------------------------------------------------------------------------


def test_flask_portal_routes_observability_seen_ledger_freeze_parity(
    tmp_path: Path,
) -> None:
    pytest.importorskip("flask")
    from decoy.app import create_app as create_portal_app

    db_path = tmp_path / "portal.db"
    sync_path = tmp_path / "sync_status.json"
    manifest_path = tmp_path / "manifest.json"
    manifest = build_seed(
        db_path=db_path,
        sync_status_path=sync_path,
        manifest_path=manifest_path,
        admin_password=TEST_ADMIN_PASSWORD,
        gate_path=None,
    )

    portal_app = create_portal_app(
        {
            "DB_PATH": str(db_path),
            "SYNC_STATUS_PATH": str(sync_path),
            "TESTING": True,
        }
    )

    sessions_db_path = tmp_path / "sessions.db"
    sessions_conn = obs_db.connect(str(sessions_db_path))
    world_store = WorldStateStore(tmp_path / "world_state.db")

    def _init_ident(ident: str) -> None:
        world_store.init_world(
            ident,
            container_id="decoy-00112233",
            login_user="admin",
            last_sync_at=manifest["last_sync_at"],
            source_host=manifest["source_host"],
            seed_manifest=manifest,
            rootfs_manifest=DEFAULT_ROOTFS_MANIFEST_PATH,
        )

    def _hit(
        client: Any,
        method: str,
        url: str,
        *,
        identity_id: str,
        session_id: str,
        data: dict[str, str] | None = None,
    ) -> Any:
        path, _, query = url.partition("?")
        resp = client.open(url, method=method, data=data, follow_redirects=False)
        ev = Event(
            door=Door.WEB,
            type=EventType.WEB_REQUEST,
            session_id=session_id,
            identity_id=identity_id,
            payload={
                "method": method,
                "path": path,
                "query": query or None,
                "status_code": resp.status_code,
                "redirect_location": resp.headers.get("Location"),
            },
        )
        assert (
            obs_ingest.handle_message(
                sessions_conn, {"data": ev.model_dump_json()}, stream="events"
            )
            == "stored"
        )
        sessions_conn.commit()
        return resp

    try:
        with SqliteSeenLedgerReader(sessions_db_path) as ledger_reader:
            # --- 1. Unauthenticated redirects, non-page endpoints, and dashboard -> 0 DB freezes ---
            id_zero = "id-web-zero"
            _init_ident(id_zero)
            c_zero = portal_app.test_client()
            for protected in ("/", "/customers", "/orders", "/invoices", "/admin"):
                r = _hit(
                    c_zero, "GET", protected, identity_id=id_zero, session_id="s-zero"
                )
                assert r.status_code == 302
                assert r.headers.get("Location") == "/login"

            assert (
                _hit(
                    c_zero, "GET", "/login", identity_id=id_zero, session_id="s-zero"
                ).status_code
                == 200
            )
            assert (
                _hit(
                    c_zero,
                    "POST",
                    "/login",
                    identity_id=id_zero,
                    session_id="s-zero",
                    data={"username": "admin", "password": TEST_ADMIN_PASSWORD},
                ).status_code
                == 302
            )
            assert (
                _hit(
                    c_zero, "GET", "/", identity_id=id_zero, session_id="s-zero"
                ).status_code
                == 200
            )
            assert (
                _hit(
                    c_zero, "GET", "/healthz", identity_id=id_zero, session_id="s-zero"
                ).status_code
                == 200
            )
            assert (
                _hit(
                    c_zero,
                    "GET",
                    "/static/style.css",
                    identity_id=id_zero,
                    session_id="s-zero",
                ).status_code
                == 200
            )
            assert (
                _hit(
                    c_zero, "GET", "/logout", identity_id=id_zero, session_id="s-zero"
                ).status_code
                == 302
            )

            freeze_zero = evaluate_freeze_state(
                ledger_reader.list_seen(id_zero),
                login_user="admin",
                entity_ids_resolver=make_world_entity_ids_resolver(
                    world_store, id_zero
                ),
            )
            assert freeze_zero.whole_datastore_frozen is False
            assert freeze_zero.frozen_db_scopes == ()
            for tbl in ("customers", "orders", "invoices", "api_keys", "audit_log"):
                assert is_db_insert_frozen(freeze_zero, tbl) == (False, None)

            # --- 2. Authenticated detail 200s freeze only bounded rows/slices ---
            id_detail = "id-web-detail"
            _init_ident(id_detail)
            c_detail = portal_app.test_client()
            assert (
                _hit(
                    c_detail,
                    "POST",
                    "/login",
                    identity_id=id_detail,
                    session_id="s-detail",
                    data={"username": "admin", "password": TEST_ADMIN_PASSWORD},
                ).status_code
                == 302
            )

            seeded_order = manifest["orders"][0]
            seeded_invoice = manifest["invoices"][0]
            orders_by_id = {int(o["id"]): o for o in manifest["orders"]}
            inv_order_cid = int(
                orders_by_id[int(seeded_invoice["order_id"])]["customer_id"]
            )
            touched_cids = {1, int(seeded_order["customer_id"]), inv_order_cid}
            unrelated_cid = next(cid for cid in range(1, 50) if cid not in touched_cids)

            assert (
                _hit(
                    c_detail,
                    "GET",
                    "/customers/CUS-0001",
                    identity_id=id_detail,
                    session_id="s-detail",
                ).status_code
                == 200
            )
            assert (
                _hit(
                    c_detail,
                    "GET",
                    f"/orders/{seeded_order['ref']}",
                    identity_id=id_detail,
                    session_id="s-detail",
                ).status_code
                == 200
            )
            assert (
                _hit(
                    c_detail,
                    "GET",
                    f"/invoices/{seeded_invoice['invoice_no']}",
                    identity_id=id_detail,
                    session_id="s-detail",
                ).status_code
                == 200
            )

            freeze_detail = evaluate_freeze_state(
                ledger_reader.list_seen(id_detail),
                login_user="admin",
                entity_ids_resolver=make_world_entity_ids_resolver(
                    world_store, id_detail
                ),
            )
            # Customer 1's order slice is frozen, while unrelated customer remains injectable!
            assert is_db_insert_frozen(
                freeze_detail, "orders", fk_refs={"customer_id": 1}
            )[0]
            assert is_db_insert_frozen(
                freeze_detail, "orders", fk_refs={"customer_id": unrelated_cid}
            ) == (False, None)
            # Customers table itself is NOT globally frozen.
            assert is_db_insert_frozen(
                freeze_detail, "customers", pk_int=151, unique_key="CUS-0151"
            ) == (False, None)

            # --- 3. Authenticated detail 404 & unmatched web 404 ---
            id_404 = "id-web-404"
            _init_ident(id_404)
            c_404 = portal_app.test_client()
            _hit(
                c_404,
                "POST",
                "/login",
                identity_id=id_404,
                session_id="s-404",
                data={"username": "admin", "password": TEST_ADMIN_PASSWORD},
            )
            assert (
                _hit(
                    c_404,
                    "GET",
                    "/orders/VSL2612-9999",
                    identity_id=id_404,
                    session_id="s-404",
                ).status_code
                == 404
            )
            assert (
                _hit(
                    c_404,
                    "GET",
                    "/secret.bak",
                    identity_id=id_404,
                    session_id="s-404",
                ).status_code
                == 404
            )

            freeze_404 = evaluate_freeze_state(
                ledger_reader.list_seen(id_404),
                login_user="admin",
                entity_ids_resolver=make_world_entity_ids_resolver(world_store, id_404),
            )
            assert is_db_insert_frozen(
                freeze_404, "orders", pk_int=601, unique_key="VSL2612-9999"
            )[0]
            assert is_db_insert_frozen(
                freeze_404, "orders", pk_int=601, unique_key="VSL2612-9998"
            ) == (False, None)
            assert "/secret.bak" in freeze_404.frozen_web_paths
            assert is_file_path_frozen(freeze_404, "/var/www/html/secret.bak")[0]
            assert is_file_path_frozen(freeze_404, "/var/www/secret.bak")[0]

            # --- 4. Authenticated list/admin 200s & SQLi whole_datastore escalation ---
            id_lists = "id-web-lists"
            _init_ident(id_lists)
            c_lists = portal_app.test_client()
            _hit(
                c_lists,
                "POST",
                "/login",
                identity_id=id_lists,
                session_id="s-lists",
                data={"username": "admin", "password": TEST_ADMIN_PASSWORD},
            )

            assert (
                _hit(
                    c_lists,
                    "GET",
                    "/customers?q=Nile",
                    identity_id=id_lists,
                    session_id="s-lists",
                ).status_code
                == 200
            )
            f_cust = evaluate_freeze_state(ledger_reader.list_seen(id_lists))
            assert is_db_insert_frozen(f_cust, "customers")[0]
            assert is_db_insert_frozen(f_cust, "orders") == (False, None)

            assert (
                _hit(
                    c_lists,
                    "GET",
                    "/orders",
                    identity_id=id_lists,
                    session_id="s-lists",
                ).status_code
                == 200
            )
            f_ord = evaluate_freeze_state(ledger_reader.list_seen(id_lists))
            assert is_db_insert_frozen(f_ord, "orders")[0]
            assert is_db_insert_frozen(f_ord, "invoices") == (False, None)

            assert (
                _hit(
                    c_lists,
                    "GET",
                    "/invoices",
                    identity_id=id_lists,
                    session_id="s-lists",
                ).status_code
                == 200
            )
            f_inv = evaluate_freeze_state(ledger_reader.list_seen(id_lists))
            assert is_db_insert_frozen(f_inv, "invoices")[0]
            assert is_db_insert_frozen(f_inv, "api_keys") == (False, None)

            assert (
                _hit(
                    c_lists,
                    "GET",
                    "/admin",
                    identity_id=id_lists,
                    session_id="s-lists",
                ).status_code
                == 200
            )
            f_adm = evaluate_freeze_state(ledger_reader.list_seen(id_lists))
            for tbl in ("users", "api_keys", "audit_log"):
                assert is_db_insert_frozen(f_adm, tbl)[0]
            assert f_adm.whole_datastore_frozen is False

            # SQLi probe on /customers escalates to whole_datastore_frozen.
            _hit(
                c_lists,
                "GET",
                "/customers?q=' OR 1=1--",
                identity_id=id_lists,
                session_id="s-lists",
            )
            f_sqli = evaluate_freeze_state(ledger_reader.list_seen(id_lists))
            assert f_sqli.whole_datastore_frozen is True
    finally:
        world_store.close()
        sessions_conn.close()


# ---------------------------------------------------------------------------
# 3. Full Semester 1 Demo Story End-to-End — Rehearsed Twice Back-to-Back
# ---------------------------------------------------------------------------


def test_full_semester1_demo_story_rehearsed_twice_back_to_back(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "stub")
    monkeypatch.delenv("REDIS_URL", raising=False)

    sessions_db_path = tmp_path / "sessions.db"
    obs_db.connect(str(sessions_db_path)).close()
    sessions_conn = sqlite3.connect(
        str(sessions_db_path), timeout=10, check_same_thread=False
    )
    sessions_lock = threading.RLock()
    world_store = WorldStateStore(tmp_path / "world_state.db")
    seed_manifest = build_seed_manifest()
    universe = build_universe_slice()

    brain_engine = BrainEngine()
    brain_app = create_brain_app()
    brain_test_client = TestClient(brain_app)
    brain_http = httpx.Client(transport=_TestClientTransport(brain_test_client))
    brain_client = BrainArtifactClient("http://brain.local", client=brain_http)

    # Track register-before-plant order per injected path.
    register_before_write_checks: dict[tuple[str, str], tuple[bool, bool]] = {}

    def _on_inject_check(container_id: str, path: str, _req: InjectRequest) -> None:
        # Check whether this path is already registered in sessions.db AND
        # BrainEngine._tokens strictly before disk write.
        with sessions_lock:
            rows = obs_db.query(
                sessions_conn,
                "SELECT token_id FROM honeytokens WHERE path = ?",
                (path,),
            )
        in_sessions_db = len(rows) > 0
        in_brain_tokens = any(str(r["token_id"]) in brain_engine._tokens for r in rows)
        register_before_write_checks[(container_id, path)] = (
            in_sessions_db,
            in_brain_tokens,
        )

    backend = _TmpFsControllerBackend(
        tmp_path / "containers", on_inject_hook=_on_inject_check
    )
    controller_app = create_controller_app(backend=backend)
    controller_test_client = TestClient(controller_app)
    controller_http = httpx.Client(
        transport=_TestClientTransport(controller_test_client)
    )
    controller_client = HttpControllerInjectorClient(
        "http://controller.local", client=controller_http
    )

    seen_reader = SqliteSeenLedgerReader(sessions_db_path)

    class _DemoBus:
        def __init__(self) -> None:
            self.engine: InjectorEngine | None = None
            self.profiles_emitted: list[dict[str, Any]] = []
            self.action_results: list[Any] = []

        def publish_event(self, event: Event | Mapping[str, Any]) -> None:
            ev = event if isinstance(event, Event) else Event.model_validate(event)
            raw = ev.model_dump_json()

            # 1. Persist to sessions.db via real observability.ingest.
            with sessions_lock:
                status = obs_ingest.handle_message(
                    sessions_conn, {"data": raw}, stream="events"
                )
                sessions_conn.commit()
            assert status in ("stored", "duplicate")

            # 2. Feed into real BrainEngine.
            outputs = brain_engine.process_event(ev)

            # 3. Feed into real observability.labeller; publish resulting event_labelled.
            labelled_ev = obs_labeller.label_message({"data": raw})
            if labelled_ev is not None:
                self.publish_event(labelled_ev)

            # 4. Deliver Brain profile/action outputs to observability & InjectorEngine.
            if outputs.profile_message is not None:
                self.publish_profile(outputs.profile_message.model_dump_json())
            if outputs.action_message is not None:
                self.publish_action(outputs.action_message.model_dump_json())

        def publish_profile(self, raw_json: str) -> None:
            with sessions_lock:
                obs_ingest.handle_message(
                    sessions_conn, {"data": raw_json}, stream="profiles"
                )
                sessions_conn.commit()
            self.profiles_emitted.append(json.loads(raw_json))
            assert self.engine is not None
            assert self.engine.handle_profile_payload(raw_json) is True

        def publish_action(self, raw_json: str) -> Any:
            with sessions_lock:
                obs_ingest.handle_message(
                    sessions_conn, {"data": raw_json}, stream="actions"
                )
                sessions_conn.commit()
            assert self.engine is not None
            res = self.engine.handle_action_payload(raw_json)
            self.action_results.append(res)
            return res

    bus = _DemoBus()
    injector_engine = InjectorEngine(
        world_state=world_store,
        seen_reader=seen_reader,
        brain_client=brain_client,
        file_injector=controller_client,
        event_publisher=bus,
        universe_slice=universe,
        seed_manifest=seed_manifest,
        session_lookup_retries=1,
        session_lookup_delay_s=0.0,
        sleep_fn=lambda _s: None,
    )
    bus.engine = injector_engine

    # Route Brain's internal llm_call events directly into sessions.db (zero Redis).
    def _ingest_llm_call(raw: str) -> None:
        with sessions_lock:
            obs_ingest.handle_message(sessions_conn, {"data": raw}, stream="events")
            sessions_conn.commit()

    brain_events.set_sink(_ingest_llm_call)

    registry_app = create_registry_app(
        db_path=tmp_path / "registry.db",
        gate_path=GATE_YAML_PATH,
        on_event=bus.publish_event,
    )

    try:
        with TestClient(registry_app) as registry_client:
            for run_idx in (1, 2):
                src_ip = f"203.0.113.{10 * run_idx}"
                visitor_key = f"visitor-demo-run-{run_idx}"
                session_id = f"sess-demo-run-{run_idx}"
                before_actions_count = len(bus.action_results)

                # 1. Attacker fetches /.env -> POST /credentials/issue
                issue_resp = registry_client.post(
                    "/credentials/issue",
                    json={"source_ip": src_ip, "visitor_key": visitor_key},
                )
                assert issue_resp.status_code == 200
                issued = issue_resp.json()
                identity_id = issued["identity_id"]
                assert issued["username"] == "deploy"
                assert len(issued["password"]) == 14
                assert issued["reused"] is False

                cred_tok = obs_db.get_honeytoken(sessions_conn, f"cred-{identity_id}")
                assert cred_tok is not None
                assert cred_tok["door"] == "web"
                assert cred_tok["kind"] == "generated_credential"

                # 2. POST /auth/check denies web (doors: [ssh]) and allows ssh
                web_check = registry_client.post(
                    "/auth/check",
                    json={
                        "username": "deploy",
                        "password": issued["password"],
                        "door": "web",
                        "source_ip": src_ip,
                    },
                )
                assert web_check.status_code == 200
                assert web_check.json()["allowed"] is False

                ssh_check = registry_client.post(
                    "/auth/check",
                    json={
                        "username": "deploy",
                        "password": issued["password"],
                        "door": "ssh",
                        "source_ip": src_ip,
                    },
                )
                assert ssh_check.status_code == 200
                ssh_auth = ssh_check.json()
                assert ssh_auth["allowed"] is True
                assert ssh_auth["kind"] == "generated"
                assert ssh_auth["identity_id"] == identity_id

                # 3. POST /allocate + gate_decision + container_allocated + session_started
                alloc_resp = controller_test_client.post(
                    "/allocate",
                    json={"identity_id": identity_id},
                )
                assert alloc_resp.status_code == 200
                container_id = alloc_resp.json()["container_id"]
                assert alloc_resp.json()["reused"] is False

                bus.publish_event(
                    Event(
                        door=Door.SSH,
                        type=EventType.GATE_DECISION,
                        session_id=session_id,
                        identity_id=identity_id,
                        payload={
                            "decision": "allow",
                            "reason": "generated_credential",
                            "username": "deploy",
                            "credential_kind": "generated",
                            "src_ip": src_ip,
                        },
                    )
                )
                bus.publish_event(
                    Event(
                        door=Door.INTERNAL,
                        type=EventType.CONTAINER_ALLOCATED,
                        session_id=None,
                        identity_id=identity_id,
                        payload={"container_id": container_id, "reused": False},
                    )
                )
                bus.publish_event(
                    Event(
                        door=Door.SSH,
                        type=EventType.SESSION_STARTED,
                        session_id=session_id,
                        identity_id=identity_id,
                        payload={
                            "src_ip": src_ip,
                            "username": "deploy",
                            "credential_kind": "generated",
                            "container_id": container_id,
                        },
                    )
                )

                # Cross-door generated credential usage must raise a HIGH alert in sessions.db!
                cross_door_alerts = obs_db.query(
                    sessions_conn,
                    "SELECT severity, kind, token_id FROM alerts "
                    "WHERE identity_id = ? AND severity = 'high' AND kind = 'honeytoken_used'",
                    (identity_id,),
                )
                assert len(cross_door_alerts) == 1
                assert cross_door_alerts[0]["token_id"] == f"cred-{identity_id}"

                # 4. Attacker lists ~/.ssh and runs credential-hunting SSH commands
                for cmd in (
                    "ls -la ~/.ssh",
                    "grep -rn password /opt",
                    "cat /home/deploy/.bash_history",
                    "cat ~/.env.local",
                ):
                    bus.publish_event(
                        Event(
                            door=Door.SSH,
                            type=EventType.SSH_COMMAND,
                            session_id=session_id,
                            identity_id=identity_id,
                            payload={"command": cmd},
                        )
                    )

                # BrainEngine profiled credential_hunting and proposed automatic add_file
                run_profiles = [
                    p for p in bus.profiles_emitted if p["identity_id"] == identity_id
                ]
                assert len(run_profiles) >= 1
                assert run_profiles[-1]["profile"]["goal"] == "credential_hunting"

                auto_results = bus.action_results[before_actions_count:]
                injected_auto = [r for r in auto_results if r.status == "injected"]
                assert len(injected_auto) >= 1
                auto_path = injected_auto[0].target_path
                assert auto_path == "/home/deploy/.aws/credentials"
                assert (
                    backend.container_dir(container_id) / auto_path.lstrip("/")
                ).is_file()

                # 5. plant_honeytoken ActionMessage (env_backup -> /opt/backups/portal.env.bak)
                ht_action = ActionMessage(
                    session_id=session_id,
                    identity_id=identity_id,
                    proposal=ProposedAction(
                        action=ActionType.PLANT_HONEYTOKEN,
                        artifact_type=ArtifactType.ENV_BACKUP,
                        rationale="Attacker probed .env files; plant tracked API key.",
                    ),
                )
                ht_res = bus.publish_action(ht_action.model_dump_json())
                assert ht_res.status == "planted"
                assert ht_res.token_id is not None
                assert ht_res.target_path is not None
                assert not ht_res.target_path.startswith("/home/deploy/.ssh/")
                token_id = ht_res.token_id

                # Confirm strict register-before-plant happened before disk write!
                assert register_before_write_checks[
                    (container_id, ht_res.target_path)
                ] == (
                    True,
                    True,
                )

                planted_disk = backend.container_dir(
                    container_id
                ) / ht_res.target_path.lstrip("/")
                assert planted_disk.is_file()
                planted_text = planted_disk.read_text(encoding="utf-8")
                assert HONEYTOKEN_PLACEHOLDER not in planted_text
                assert "vsk_live_" in planted_text
                assert world_store.path_exists(identity_id, ht_res.target_path)
                ws_tokens = world_store.list_honeytokens(identity_id)
                assert any(t["token_id"] == token_id for t in ws_tokens)

                # 6. All 16 baseline rootfs files remain byte-identical, and ~/.ssh stays untouched
                rec = backend.get_record(container_id)
                assert len(rec["baseline_bytes"]) == 16
                for dest, expected_bytes in rec["baseline_bytes"].items():
                    actual = (
                        backend.container_dir(container_id) / dest.lstrip("/")
                    ).read_bytes()
                    assert actual == expected_bytes, f"baseline file altered: {dest}"

                ssh_dir = (
                    backend.container_dir(container_id) / "home" / "deploy" / ".ssh"
                )
                ssh_files = sorted(p.name for p in ssh_dir.iterdir())
                assert ssh_files == ["config"]

                # 7. Attacker reads planted honeytoken file via SSH -> MEDIUM alert
                bus.publish_event(
                    Event(
                        door=Door.SSH,
                        type=EventType.SSH_COMMAND,
                        session_id=session_id,
                        identity_id=identity_id,
                        payload={"command": f"cat {ht_res.target_path}"},
                    )
                )
                medium_alerts = obs_db.query(
                    sessions_conn,
                    "SELECT severity, kind, token_id FROM alerts "
                    "WHERE identity_id = ? AND severity = 'medium' AND kind = 'honeytoken_access'",
                    (identity_id,),
                )
                assert len(medium_alerts) == 1
                assert medium_alerts[0]["token_id"] == token_id

                # 8. External honeytoken_used callback -> HIGH alert attributed to attacker + Brain resolves token_id
                bus.publish_event(
                    Event(
                        door=Door.WEB,
                        type=EventType.HONEYTOKEN_USED,
                        session_id=None,
                        identity_id=None,
                        payload={
                            "token_id": token_id,
                            "source": "callback",
                            "src_ip": "198.51.100.77",
                            "user_agent": "curl/8.5.0",
                        },
                    )
                )
                cb_alerts = obs_db.query(
                    sessions_conn,
                    "SELECT severity, kind, session_id, identity_id, token_id FROM alerts "
                    "WHERE token_id = ? AND severity = 'high' AND kind = 'honeytoken_used'",
                    (token_id,),
                )
                assert len(cb_alerts) == 1
                assert cb_alerts[0]["session_id"] == session_id
                assert cb_alerts[0]["identity_id"] == identity_id

                brain_state = brain_engine.get_session(session_id)
                assert brain_state is not None
                assert brain_state.honeytoken_triggered is True

                # 9. Destroying container blocks late inject with 404 not_found; classify_zfs_diff separates entries
                backend.mark_destroying(container_id)
                late_proposal = FileArtifactProposal(
                    target_path="/tmp/late_after_destroy.txt",
                    content="Late note for alex-app01.corp.vessara.com.\n",
                    owner="deploy",
                    group="deploy",
                    mode="0640",
                    mtime="2026-11-25T08:00:00Z",
                )
                with pytest.raises(ControllerInjectError) as exc_late:
                    controller_client.inject_file(container_id, late_proposal)
                assert exc_late.value.status_code == 404
                assert exc_late.value.code == "not_found"
                assert exc_late.value.retryable is False

                # Build synthetic ZFS diff combining backend's recorded injected entries + attacker edits
                zfs_diff_payload = {
                    "method": "zfs_diff",
                    "truncated": False,
                    "entries": [
                        *rec["diff_entries"],
                        {
                            "change": "added",
                            "type": "file",
                            "path": "/tmp/linpeas.sh",
                            "ts": datetime.now(UTC).isoformat(),
                        },
                        {
                            "change": "modified",
                            "type": "file",
                            "path": "/home/deploy/.bash_history",
                            "ts": datetime.now(UTC).isoformat(),
                        },
                    ],
                }
                classified = classify_zfs_diff(
                    zfs_diff_payload, world_store, identity_id
                )
                injected_paths = {e["path"] for e in classified["injected_entries"]}
                attacker_paths = {e["path"] for e in classified["attacker_entries"]}
                assert "/home/deploy/.aws" in injected_paths
                assert "/home/deploy/.aws/credentials" in injected_paths
                assert ht_res.target_path in injected_paths
                assert attacker_paths == {
                    "/tmp/linpeas.sh",
                    "/home/deploy/.bash_history",
                }
    finally:
        brain_events.set_sink(None)
        brain_events.reset_redis()
        controller_client.close()
        controller_http.close()
        brain_client.close()
        brain_http.close()
        seen_reader.close()
        world_store.close()
        sessions_conn.close()


# ---------------------------------------------------------------------------
# 4. Real FastAPI run_smoke_test() verification
# ---------------------------------------------------------------------------


def test_real_fastapi_run_smoke_test_allocate_and_brain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "stub")
    monkeypatch.delenv("REDIS_URL", raising=False)
    brain_events.set_sink(lambda _raw: None)

    backend = _TmpFsControllerBackend(tmp_path / "smoke_containers")
    controller_app = create_controller_app(backend=backend)
    brain_app = create_brain_app()

    ctrl_tc = TestClient(controller_app)
    brain_tc = TestClient(brain_app)
    ctrl_http = httpx.Client(transport=_TestClientTransport(ctrl_tc))
    brain_http = httpx.Client(transport=_TestClientTransport(brain_tc))

    try:
        report = run_smoke_test(
            controller_url="http://controller.local",
            brain_url="http://brain.local",
            allocate=True,
            use_brain=True,
            controller_http_client=ctrl_http,
            brain_http_client=brain_http,
        )
        assert report.ok is True, f"smoke test failed: {report}"
        assert report.allocated_ephemeral is True
        assert report.duplicate_blocked_409 is True
        assert report.used_brain is True
        assert report.destroyed_ephemeral is True
        assert report.token_id is not None
        assert report.target_path == "/home/deploy/.aws/credentials"
        assert backend.list_containers().containers == []
    finally:
        brain_events.set_sink(None)
        brain_events.reset_redis()
        ctrl_http.close()
        brain_http.close()
