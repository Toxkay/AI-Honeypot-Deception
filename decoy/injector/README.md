# Host-Side Decoy Injector (`decoy/injector/`)

Host-side service that consumes Brain v0.2 `profiles` and `actions` Redis Streams, enforces the freeze rule against Security D's read-only `sessions.db`, requests tailored artifacts from Brain's `POST /generate-artifact`, validates and registers honeytokens before planting, injects files through Security B's Controller, and maintains per-attacker state in `world_state.db`.

## Architecture & Pipeline

1. **Stream Ordering & Idempotency (`run_consumer`, `InjectorEngine`)**
   - Uses a dedicated Redis consumer group (`INJECTOR_GROUP`, default `injector`) on `profiles` and `actions`.
   - On startup, drains pending (`"0"`) messages on `profiles` first, then `actions`.
   - Within every live `XREADGROUP` batch, sorts `profiles` before `actions` so newly emitted profiles are cached before artifact generation runs.
   - Deduplicates redelivered `ActionMessage` payloads via a bounded SHA-256 cache (`2048` entries) and falls back to `sessions.db` (`profiles`, `sessions`, `events`) and Controller `GET /containers` after restarts.

2. **Two-Phase TOCTOU Freeze Pipeline**
   - **Snapshot 1 (Pre-Generation):** Reads `seen_ledger` from `sessions.db` (`mode=ro`, `PRAGMA query_only = ON`) and resolves `200 OK` detail routes (`customer_detail`, `order_detail`, `invoice_detail`) to bounded PKs/FKs via `make_world_entity_ids_resolver()`. Sends a prompt-safe `world_state_slice` (`include_internal_ids=False`, stripping `identity_id`, `container_id`, and `table_max_pks`) to Brain's `POST /generate-artifact`.
   - **Normalization & Guards:**
     - Parses Brain v0.2 `GeneratedArtifact` (`parse_brain_v02_artifact`) and enforces `action` vs. `honeytoken_kind` consistency.
     - **`0750` Shared-Parent Traversal Guard:** Controller creates missing parent directories with `install -d -m 0750 -o <owner> -g <group>`. For group- or world-readable (`mode & 0o044 != 0`) artifacts outside `/home/` owned by another account (e.g., `/srv/exports/customer_billing_summary_2026_11.csv` with `backup:backup 0644`), the injector sets `group = login_user` (`backup:deploy`) so the non-root SSH session can traverse newly created `0750` parent directories. Owner-only (`0600`/`0700`) and `/home/<user>/...` files are untouched.
     - **Coherent UTC `mtime` Synthesis:** If Brain omits `mtime`, synthesizes a deterministic UTC timestamp `<= last_sync_at` and `>=` both company founding and any inline/referenced dates.
   - **Snapshot 2 (Pre-Write TOCTOU Re-Check):** Re-queries `seen_ledger` immediately before validation/planting so any file, directory, or `/var/www` HTTP-404 path observed while the LLM was generating blocks injection (`path_frozen`) with zero Controller writes and zero `honeytoken_planted` events.

3. **Register-Before-Plant & World State**
   - For `plant_honeytoken`, `plant_file_honeytoken()` validates the template, substitutes `{{HONEYTOKEN}}` with a Vessara-scoped secret (`VSLK...` / `vsk_live_...`), re-validates, publishes `honeytoken_planted` (`Event` v1.0) to Redis `events` **first**, then calls `POST /containers/{id}/inject`, and finally records `world_files` + `world_honeytokens` atomically in `world_state.db`.
   - For post-destroy forensics, `decoy.state.classify_zfs_diff(diff_payload, store, identity_id)` separates injector-planted files and their non-top-level parent directories from attacker activity in Controller's `<container_id>.diff.json` (`method: "zfs_diff"`), keeping any attacker modifications, deletions, or renames of bait in `attacker_entries`.

## Running Locally

```bash
uv run python -m decoy.injector
```

### Environment Variables (`InjectorConfig`)

| Variable | Default | Purpose |
| --- | --- | --- |
| `REDIS_URL` | `redis://127.0.0.1:6379/0` | Redis URL for `profiles`, `actions`, and `events` streams |
| `SESSIONS_DB` | `sessions.db` | Path to Security D's `sessions.db` (opened lazily read-only) |
| `WORLD_STATE_DB` | `world_state.db` | Sole-owner SQLite file for `WorldStateStore` |
| `BRAIN_URL` | `http://127.0.0.1:8100` | Brain HTTP service base URL (`POST /generate-artifact`) |
| `CONTROLLER_URL` | `http://127.0.0.1:8000` | Controller HTTP service base URL (`POST /containers/{id}/inject`) |
| `CALLBACK_BASE_URL` | _(unset)_ | Optional base URL allowed for `callback_url` honeytokens |
| `SEED_MANIFEST_PATH` | _(unset)_ | Optional `manifest.json` path; defaults to fast in-memory `build_seed_manifest()` |
| `PROFILES_STREAM` | `profiles` | Input Redis stream for Brain `ProfileMessage` payloads |
| `ACTIONS_STREAM` | `actions` | Input Redis stream for Brain `ActionMessage` payloads |
| `EVENTS_STREAM` | `events` | Output Redis stream for `honeytoken_planted` events |
| `INJECTOR_GROUP` | `injector` | Redis consumer group name |
| `INJECTOR_CONSUMER` | `injector-1` | Redis consumer name |

## Live Controller / Brain Smoke Test CLI

Verify end-to-end injection and `409 path_exists` duplicate refusal against a running Controller (and optional Brain) without writing any `.db` files into the repository:

```bash
# Allocate an ephemeral container, run Brain + Controller honeytoken plant, verify 409, and destroy it:
uv run python -m decoy.injector.smoke --allocate \
  --controller-url http://127.0.0.1:8000 \
  --brain-url http://127.0.0.1:8100

# Target an already running container without Brain:
uv run python -m decoy.injector.smoke \
  --container-id decoy-1234abcd \
  --no-brain \
  --controller-url http://127.0.0.1:8000
```

## `docker-compose.yml` Snippet

Ready-to-copy service block (coordinate with compose owner before adding to root `docker-compose.yml`):

```yaml
  injector:
    build:
      context: .
      dockerfile: decoy/injector/Dockerfile
    restart: unless-stopped
    depends_on:
      - redis
      - brain
    environment:
      REDIS_URL: redis://redis:6379/0
      SESSIONS_DB: /data/sessions.db
      WORLD_STATE_DB: /world_state/world_state.db
      BRAIN_URL: http://brain:8100
      CONTROLLER_URL: http://host.docker.internal:8000
      CALLBACK_BASE_URL: ${CALLBACK_BASE_URL:-}
    volumes:
      - sessions-data:/data:ro
      - world-state-data:/world_state
```
