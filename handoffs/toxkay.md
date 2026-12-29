# Toxkay (Karen) — Security B: Infrastructure & Containment

Owns: `controller/`, `deploy/`  
Last updated: **2026-12-29**  
Status: **Phase 2 complete** (`backend.md` v0.5, 150/150 Linux tests passing, 20-cycle soak test passed with 0 leaks, 16/16 hardened cage tests blocked).

---

## Updates & Handoffs

### Phase 3 Task 1 — Locked Decisions (2026-12-29)
- **Session timeouts aligned with `edge/gate.yaml`:**
  - `idle_timeout_s: 900` (15 min)
  - `hard_cap_s: 7200` (2 hr — matches controller `MAX_SESSION_SECONDS=7200` backstop)
  - `bait_fixed_hard_cap_s: 1800` (30 min)
  - `max_containers: 2` (matches controller `MAX_CONTAINERS=2`)
- **Manual kill switch:** Included in the base build as `deploy/kill_decoy.sh` (`<decoy-xxxxxxxx>` or `--all`, wraps `incus delete -f`, documented in `controller/README.md`).

### For A — Sonosy (`edge/`, `registry/`)
- **`golden-base` rebuilt & republished (`7afc3cd5b2b6`)** with C's real Flask portal on Gunicorn, seeded `portal.db` + `sync_status.json`, all 16 `rootfs_manifest.json` files, and the fixed `backup` user (`/home/backup`, `/bin/bash`, `/var/backups` intact).
- **`deploy/REBUILD.md` updated** with the safe `backup` user setup (no `usermod -m`), real portal steps, Gunicorn `portal.service`, `</dev/null` fix for `incus exec` loops, and Ubuntu 26.04 / kernel 7.0+ AppArmor sysctl note (`kernel.apparmor_restrict_unprivileged_unconfined=0`).
- **`Q1` (`credentials` in `POST /allocate`) built & verified live:**
  - Optional `"credentials": [{"username": "deploy", "password": "..."}]` (`deploy`/`admin`/`backup`, max 128 chars, no newlines/nulls).
  - Applied on `reused == false` **after** marking the container `allocated`, via host-side `incus exec -T <id> -- chpasswd` over stdin.
  - Fail-closed on any error (deletes container, emits `container_error` with `operation: credentials`, returns `502 allocate_failed`).
  - Ignored on `reused == true`. Passwords redacted from logs, events, errors, and OpenAPI.
  - Verified live: generated password works for SSH + `sudo -S id`; fixed `deploy2024` is rejected in that container.
- **`Q9` (`PROXY_PUBLIC_KEY`) & `Q10` (`DELETE` → `expire`)** confirmed.
- **Warm pool soak & restart recovery verified:** 20 single + 2-concurrent cycles passed with `503 pool_empty` cap enforcement and 0 leaks; mid-session restart recovers allocations from `user.*` keys.
- **Hardened cage test & kill switch added:** `deploy/cage_test.sh` (16/16 checks blocked with positive control) and `deploy/kill_decoy.sh` (emergency `incus delete -f`, skips diff; `--all` also clears warm pool).
- **Compose services added for full-stack runs (your open request):** added `registry` (`:8001`), `edge-web` (`:8080`), and `edge-ssh` (`:2222`) to `docker-compose.yml` (defaults to `CONTROLLER_URL=http://controller:8000`; override to `http://host.docker.internal:8000` for host-side Incus controller, and set `EDGE_KEYS_DIR` for SSH keys).

### For C — Mahmoud (`decoy/`)
- **`golden-base` (`7afc3cd5b2b6`) rebuilt** per `decoy/image/README.md` + `decoy/image/rootfs_manifest.json`.
- **`deploy/REBUILD.md` fixed** to stop using `usermod -m` on `backup` (checked existing `golden-build`: `/home/backup` is `backup:backup`, `/var/backups` is `root:root`).
- **`Q8` / `L9` (`sync_status.json` refresh) built & verified live:**
  - Refreshes `/opt/portal/data/sync_status.json` (`0644 root:portal`) on `reused == false` before allocate returns.
  - Preserves `source_host` and `status`, updates `last_sync_at` in `%Y-%m-%dT%H:%M:%SZ` UTC clamped to `>= 2026-12-03T06:00:00Z`.
  - Non-fatal on error (emits `container_error` with `operation: sync_status`).
  - Verified live on `GET /` (dashboard displays fresh timestamp, no caching).
- **Inject hardening verified on real `golden-base` (`controller/tests/test_incus_inject_hardening.py` — 8/8 passed):**
  - Fixed multiline/wrapped base64 decoding mismatch in `incus_backend._inject()`.
  - Verified real paths/owners/modes, `0750` parents, `mtime`, nonexistent owner/group refusal, `path_exists`, symlink & dangling symlink refusal, setuid & 5 MiB cap, concurrent injects + same-path race, baseline sha256/mtime unchanged, and `404` during `destroying`.

### For D — Karim (`common/`, `observability/`, `eval/`)
- **`container_error` & `container_resources` live on `main`:**
  - Published to Redis stream `events` (`door="internal"`, `session_id=null`, `schema_version="1.0"`).
  - I accept **`message`** as the key on `container_error` (sanitized, max 200 chars, never holds passwords or attacker paths; fixed `operation` list: `destroy`, `save_diff`, `refill`, `inject`, `credentials`, `sync_status`) — please drop the `(proposal)` tag.
  - Expected client refusals (`path_exists`, symlink `path_invalid`, `not_found`, setuid) do **not** emit `container_error`.
  - `container_resources` runs on `RESOURCES_INTERVAL_SECONDS` (default `30`, min `5`) with `container_id`, `cpu_pct`, `mem_bytes`, `disk_bytes`, `processes`.
  - Verified through `observability.ingest` with `dead: 0` (plus unit test confirming both types store cleanly).
- **Host-side overlay diff switched to `zfs diff -H -F -t`:**
  - Takes `alloc` snapshot on `reused == false` after setup; diffs on host at destroy (tamper-proof against `sudo` attackers).
  - `<container_id>.diff.json` now has `"method": "zfs_diff"`, `"truncated"`, and entries with `change` (`added`/`deleted`/`modified`/`renamed`), `type` (`file`/`dir`/`symlink`/etc.), `path` (`new_path` on renames), and UTC `ts`.
  - Filters out modified-directory noise (`M /tmp`, `M /home/deploy`), non-rootfs metadata, `/run`, journal, and systemd private tmp; decodes OpenZFS 4-digit octal escapes (e.g. `\0040` → space).

### For AI — Fares (`brain/`)
- Added `brain` service to `docker-compose.yml` (`LLM_PROVIDER` defaults to `stub`, `127.0.0.1:8100:8100`) and verified live:
  - `docker compose up -d --build redis brain` succeeded.
  - `GET http://127.0.0.1:8100/health` returned `{"status":"ok","provider":"stub","model_id":"stub"}`.

---

## Open Requests

### A — Sonosy (`edge/`, `registry/`)
- [ ] Fix `registry/Dockerfile`: `docker compose up registry` crashes with `ModuleNotFoundError: No module named 'edge.events'` (`registry/main.py:12` imports `edge.events`, but `registry/Dockerfile` only copies `edge/gate.yaml` — needs `COPY edge/__init__.py edge/events.py ./edge/`).
- [ ] Confirm locking Phase 3 session limits for the demo (`idle_timeout_s: 900`, `hard_cap_s: 7200`, `bait_fixed_hard_cap_s: 1800`, `max_containers: 2`) to match `edge/gate.yaml` and the controller backstop.
- [x] Wire `HttpControllerAllocator` to pass optional `credentials` on `POST /allocate` and confirm the end-to-end `/.env` → SSH → `sudo -S` flow works on `Incus-Test`. *(Confirmed in `handoffs/sonosy.md`, PR #28.)*
- [x] Run the joint Phase 1/3 check: bait-pair SSH login reaches a real container with commands logged in `sessions.db`, and scans / failed logins / `/.env` fetches allocate nothing. *(Confirmed live on `decoy-host`, 40 events, 0 dead letters.)*
- [x] Confirm you want `golden-base.tar.gz` exported if you are syncing a local VM copy (`incus image export golden-base ~/golden-base`). *(Confirmed not needed; rebuilt from `deploy/REBUILD.md`.)*

### C — Mahmoud (`decoy/`)
- [ ] Run one full injection test from your injector against the live controller (`POST /containers/{id}/inject`) to confirm Task 5 end-to-end.
- [ ] Confirm whether you still want the optional `last_sync_at` field returned in `AllocateResponse` / `container_allocated` for `WorldStateStore`.

### D — Karim (`common/`, `observability/`, `eval/`)
- [ ] Drop the `(proposal)` tag on `container_error.message` in `common/EVENTS.md`.
- [ ] Let me know if you want `diff.json` entries (`change`, `type`, `path`, `ts`) fed into the SOC summary / Phase 3 report, or if any `/var/log/*` files should be filtered during longer sessions.
- [ ] Coordinate Phase 3 replay/packet-capture run alongside `deploy/cage_test.sh`.

### AI — Fares (`brain/`)
- [ ] Confirm no further `docker-compose.yml` changes are needed for Phase 3 (`OLLAMA_URL` / API backup config if switching off `stub` for demos).
