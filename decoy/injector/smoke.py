"""Live Controller / Brain end-to-end smoke-test CLI for ``decoy/injector/``.

Run with:
    uv run python -m decoy.injector.smoke --allocate
    uv run python -m decoy.injector.smoke --container-id decoy-1234abcd --no-brain
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import tempfile
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from decoy.image.build_seed import build_seed_manifest
from decoy.injector.adapters import InMemorySeenLedgerReader
from decoy.injector.clients import (
    BrainArtifactClient,
    ControllerInjectError,
    HttpControllerInjectorClient,
)
from decoy.injector.injector import InjectorEngine
from decoy.injector.models import FileArtifactProposal
from decoy.injector.validator import validate_file_proposal
from decoy.state.world_state import DEFAULT_ROOTFS_MANIFEST_PATH, WorldStateStore
from decoy.universe.context import build_universe_slice

DEFAULT_NO_BRAIN_TARGET_PATH = "/tmp/vessara_sync_smoke.txt"


@dataclass(frozen=True)
class SmokeTestReport:
    """Structured outcome of a live Controller/Brain injection smoke test."""

    ok: bool
    container_id: str
    allocated_ephemeral: bool
    target_path: str
    token_id: str | None
    duplicate_blocked_409: bool
    used_brain: bool
    destroyed_ephemeral: bool
    detail: str


class _InMemoryEventPublisher:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def publish_event(self, event: Mapping[str, Any]) -> None:
        self.events.append(dict(event))


def run_smoke_test(
    *,
    controller_url: str = "http://127.0.0.1:8000",
    brain_url: str = "http://127.0.0.1:8100",
    container_id: str | None = None,
    allocate: bool = False,
    use_brain: bool = True,
    target_path: str | None = None,
    login_user: str = "deploy",
    controller_http_client: httpx.Client | None = None,
    brain_http_client: httpx.Client | None = None,
) -> SmokeTestReport:
    """Run a live end-to-end injection + 409 duplicate-refusal smoke test."""
    effective_cid = (
        container_id.strip()
        if isinstance(container_id, str) and container_id.strip()
        else None
    )
    if effective_cid is None and not allocate:
        raise ValueError("must provide either container_id or allocate=True")

    base_ctrl = controller_url.rstrip("/")
    owns_ctrl_http = controller_http_client is None
    ctrl_http = (
        controller_http_client
        if controller_http_client is not None
        else httpx.Client(base_url=base_ctrl, timeout=15.0)
    )

    identity_id = f"smoke-{uuid.uuid4().hex[:12]}"
    session_id = f"sess-{identity_id}"
    allocated_ephemeral = False
    allocated_id: str | None = None
    destroyed_ephemeral = False

    ok = False
    planted_path = target_path or ("" if use_brain else DEFAULT_NO_BRAIN_TARGET_PATH)
    token_id: str | None = None
    duplicate_blocked_409 = False
    detail = ""

    try:
        if effective_cid is None:
            try:
                alloc_resp = ctrl_http.post(
                    f"{base_ctrl}/allocate",
                    json={"identity_id": identity_id},
                )
            except httpx.HTTPError as exc:
                detail = f"controller /allocate network error: {exc}"
                alloc_resp = None

            if alloc_resp is not None:
                if alloc_resp.status_code < 200 or alloc_resp.status_code >= 300:
                    detail = (
                        f"controller /allocate returned HTTP {alloc_resp.status_code}"
                    )
                else:
                    try:
                        alloc_body = alloc_resp.json()
                    except ValueError:
                        alloc_body = None
                    cid_val = (
                        alloc_body.get("container_id")
                        if isinstance(alloc_body, Mapping)
                        else None
                    )
                    if not isinstance(cid_val, str) or not cid_val.strip():
                        detail = "controller /allocate missing container_id"
                    else:
                        allocated_id = cid_val.strip()
                        effective_cid = allocated_id
                        allocated_ephemeral = True

        if effective_cid is not None:
            with tempfile.TemporaryDirectory(prefix="decoy-smoke-") as tmp_dir:
                seed_manifest = build_seed_manifest()
                universe = build_universe_slice()
                store = WorldStateStore(Path(tmp_dir) / "world_state.db")
                controller_client = HttpControllerInjectorClient(
                    controller_url, client=ctrl_http
                )
                try:
                    dup_proposal: FileArtifactProposal | None = None
                    if use_brain:
                        seen_reader = InMemorySeenLedgerReader(
                            sessions_by_identity={
                                identity_id: {
                                    "session_id": session_id,
                                    "username": login_user,
                                    "container_id": effective_cid,
                                }
                            }
                        )
                        publisher = _InMemoryEventPublisher()
                        brain_client = BrainArtifactClient(
                            brain_url, client=brain_http_client
                        )
                        try:
                            engine = InjectorEngine(
                                world_state=store,
                                seen_reader=seen_reader,
                                brain_client=brain_client,
                                file_injector=controller_client,
                                event_publisher=publisher,
                                universe_slice=universe,
                                seed_manifest=seed_manifest,
                                session_lookup_retries=1,
                                session_lookup_delay_s=0.0,
                                sleep_fn=lambda _s: None,
                            )
                            profile_msg = json.dumps(
                                {
                                    "schema_version": "0.2",
                                    "session_id": session_id,
                                    "identity_id": identity_id,
                                    "ts": "2026-12-04T09:10:00Z",
                                    "profile": {
                                        "schema_version": "0.2",
                                        "actor_type": "human",
                                        "goal": "credential_hunting",
                                        "target_keywords": ["aws", ".env"],
                                        "skill_level": "medium",
                                        "domain": "both",
                                        "environment": "linux_server",
                                        "confidence": 0.85,
                                        "events_seen": 4,
                                    },
                                }
                            )
                            action_msg = json.dumps(
                                {
                                    "schema_version": "0.2",
                                    "session_id": session_id,
                                    "identity_id": identity_id,
                                    "ts": "2026-12-04T09:11:00Z",
                                    "proposal": {
                                        "schema_version": "0.2",
                                        "action": "plant_honeytoken",
                                        "rationale": "Live smoke test credential hunt.",
                                        "severity": None,
                                        "artifact_type": "aws_credentials",
                                    },
                                }
                            )
                            engine.handle_profile_payload(profile_msg)
                            res = engine.handle_action_payload(action_msg)
                        finally:
                            brain_client.close()

                        if res.target_path:
                            planted_path = res.target_path
                        token_id = res.token_id

                        if (
                            res.status != "planted"
                            or not planted_path
                            or not store.path_exists(identity_id, planted_path)
                        ):
                            detail = (
                                f"brain plant failed: status={res.status} "
                                f"reason={res.reason}"
                            )
                        else:
                            file_rec = store.get_file(identity_id, planted_path)
                            dup_proposal = FileArtifactProposal(
                                target_path=planted_path,
                                content="# duplicate smoke check\n",
                                owner=str((file_rec or {}).get("owner") or login_user),
                                group=str(
                                    (file_rec or {}).get("group_name") or login_user
                                ),
                                mode=str((file_rec or {}).get("mode") or "0600"),
                                mtime=str(
                                    (file_rec or {}).get("mtime")
                                    or seed_manifest["last_sync_at"]
                                ),
                            )
                    else:
                        store.init_world(
                            identity_id,
                            container_id=effective_cid,
                            login_user=login_user,
                            last_sync_at=str(seed_manifest["last_sync_at"]),
                            source_host=str(seed_manifest["source_host"]),
                            seed_manifest=seed_manifest,
                            rootfs_manifest=DEFAULT_ROOTFS_MANIFEST_PATH,
                        )
                        planted_path = target_path or DEFAULT_NO_BRAIN_TARGET_PATH
                        proposal = FileArtifactProposal(
                            target_path=planted_path,
                            content=(
                                "Mirror sync verification for "
                                "alex-app01.corp.vessara.com.\n"
                                "Source ERP: alex-db01.corp.vessara.com\n"
                            ),
                            owner=login_user,
                            group=login_user,
                            mode="0640",
                            mtime=str(seed_manifest["last_sync_at"]),
                        )
                        val = validate_file_proposal(
                            proposal,
                            world_state=store,
                            identity_id=identity_id,
                            universe=universe,
                        )
                        if not val.ok:
                            codes = ", ".join(i.code for i in val.issues)
                            detail = f"proposal validation failed: {codes}"
                        else:
                            try:
                                inject_res = controller_client.inject_file(
                                    effective_cid, proposal
                                )
                            except ControllerInjectError as exc:
                                detail = (
                                    f"controller inject failed: "
                                    f"{exc.status_code} {exc.code}: {exc.message}"
                                )
                            else:
                                if not inject_res.ok:
                                    detail = "controller inject returned ok=False"
                                else:
                                    store.record_injected_file(
                                        identity_id,
                                        path=proposal.target_path,
                                        owner=proposal.owner,
                                        group_name=proposal.group,
                                        mode=proposal.mode,
                                        mtime=proposal.mtime,
                                        content=proposal.content,
                                    )
                                    dup_proposal = proposal

                    # Second inject to same target_path must fail with 409 path_exists.
                    if dup_proposal is not None:
                        try:
                            controller_client.inject_file(effective_cid, dup_proposal)
                        except ControllerInjectError as exc:
                            if exc.code == "path_exists" and exc.status_code == 409:
                                duplicate_blocked_409 = True
                                ok = True
                                detail = "ok"
                            else:
                                detail = (
                                    "expected 409 path_exists on duplicate inject, "
                                    f"got {exc.status_code} {exc.code}"
                                )
                        else:
                            detail = "duplicate inject unexpectedly succeeded"
                finally:
                    controller_client.close()
                    store.close()
    finally:
        if allocated_id is not None:
            try:
                encoded_id = quote(allocated_id, safe="")
                del_resp = ctrl_http.delete(f"{base_ctrl}/containers/{encoded_id}")
                if del_resp.status_code == 200:
                    del_body = del_resp.json()
                    destroyed_ephemeral = bool(
                        isinstance(del_body, Mapping) and del_body.get("destroyed")
                    )
            except (httpx.HTTPError, ValueError):
                destroyed_ephemeral = False
        if owns_ctrl_http:
            ctrl_http.close()

    return SmokeTestReport(
        ok=ok,
        container_id=effective_cid or "",
        allocated_ephemeral=allocated_ephemeral,
        target_path=planted_path,
        token_id=token_id,
        duplicate_blocked_409=duplicate_blocked_409,
        used_brain=use_brain,
        destroyed_ephemeral=destroyed_ephemeral,
        detail=detail,
    )


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run live Controller/Brain smoke test for decoy injector."
    )
    parser.add_argument("--controller-url", default="http://127.0.0.1:8000")
    parser.add_argument("--brain-url", default="http://127.0.0.1:8100")
    parser.add_argument(
        "--no-brain",
        action="store_true",
        help="Bypass Brain and inject a direct validated FileArtifactProposal.",
    )
    parser.add_argument("--container-id", default=None)
    parser.add_argument(
        "--allocate",
        action="store_true",
        help="Allocate an ephemeral container via POST /allocate and destroy it afterwards.",
    )
    parser.add_argument("--target-path", default=None)
    parser.add_argument("--login-user", default="deploy")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    report = run_smoke_test(
        controller_url=args.controller_url,
        brain_url=args.brain_url,
        container_id=args.container_id,
        allocate=args.allocate,
        use_brain=not args.no_brain,
        target_path=args.target_path,
        login_user=args.login_user,
    )
    print(json.dumps(dataclasses.asdict(report), indent=2))
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
