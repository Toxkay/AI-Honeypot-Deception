# Controller (Backend contract, Docker stand-in)

FastAPI service (`app.main:app`) that implements the Backend contract
(`allocate`, `inject`, `report`, `destroy`, `list_containers`) plus `/health`.
`BACKEND=docker` is the development stand-in. `BACKEND=incus` is built in Phase 1
(all methods currently raise `NotImplementedError` and answer HTTP `501`).

The Docker stand-in is NOT a real decoy: no init system, no `sshd`, no real
isolation, and no disk limit (containers are created with `1g` memory limit,
`2` CPUs, `512` PIDs limit, and `sleep infinity`). Never use it for cage tests.

## Layout

- `app/main.py` — FastAPI app factory (`create_app`), HTTP routes, and error handlers
- `app/models.py` — Pydantic request/response schemas and input validation
- `app/errors.py` — `BackendError` and contract error codes
- `app/paths.py` — path normalization/allowlist validation and `decoy-<8 hex>` ID check
- `app/events.py` — lifecycle events in D's envelope (`schema_version` `"1.0"`, `door` `internal`). Only `container_allocated` and `container_destroyed` are published, to the Redis stream `events` when `REDIS_URL` is set; other events are log-only until D adds their types
- `app/backends/base.py` — `Backend` `Protocol` interface
- `app/backends/docker_backend.py` — `DockerBackend` development stand-in
- `app/backends/incus_backend.py` — `IncusBackend` Phase 1 stub
- `tests/` — contract (`test_contract.py`), failure-path (`test_fake_only.py`), and unit/HTTP (`test_units_and_http.py`) suites

## Run

### Prerequisites (Linux + Docker)

```bash
sudo apt update
sudo apt install -y docker.io docker-compose-v2
sudo systemctl enable --now docker
sudo usermod -aG docker $USER && newgrp docker
docker run --rm hello-world        # must succeed before retrying the controller
```

### Local (venv + pip)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
BACKEND=docker uvicorn app.main:app --port 8000
```

### Local (uv from repo root)

```bash
uv sync
BACKEND=docker uv run --directory controller uvicorn app.main:app --port 8000
```

### Docker Compose (from repo root)

```bash
docker compose up --build controller
```

This builds `controller/Dockerfile`, exposes `127.0.0.1:8000`, mounts
`/var/run/docker.sock`, and persists diffs to `./evidence` (`EVIDENCE_DIR=/evidence`).

## API

| Method & Path | Purpose |
| --- | --- |
| `GET /health` | Service status and active `BACKEND` name |
| `POST /allocate` | Allocate or reuse a running decoy for `identity_id` (1–200 chars); replaces stale non-running containers |
| `POST /containers/{container_id}/inject` | Inject a base64 file (max 5 MiB) with explicit `mode`, `owner`, `group`, and optional ISO 8601 `mtime` |
| `GET /containers` | List currently running managed decoys (excludes stopped, unmanaged, and destroying containers) |
| `GET /containers/{container_id}/report` | Return container state, timestamps, uptime, and CPU/memory/disk/PID stats |
| `DELETE /containers/{container_id}` | Idempotent teardown: marks destroying, saves `c.diff()` to `<EVIDENCE_DIR>/<container_id>.diff.json`, then force-removes |

### Example requests

```bash
curl -s localhost:8000/health
# {"status":"ok","backend":"docker"}

curl -s -X POST localhost:8000/allocate -H 'content-type: application/json' \
     -d '{"identity_id":"demo-1"}'
# {"container_id":"decoy-3fa91c2e","ip":"172.17.0.2","ssh_port":22,"reused":false}

B64=$(printf 'db pass hunter 2\n' | base64)
curl -s -X POST localhost:8000/containers/decoy-3fa91c2e/inject -H 'content-type: application/json' \
     -d "{\"path\":\"/home/notes.txt\",\"content_b64\":\"$B64\",\"mode\":\"0600\",
          \"owner\":\"1001\",\"group\":\"1001\",\"mtime\":\"2026-10-12T09:14:00Z\"}"

curl -s localhost:8000/containers
curl -s localhost:8000/containers/decoy-3fa91c2e/report
curl -s -X DELETE localhost:8000/containers/decoy-3fa91c2e
```

## Settings (environment variables)

| Variable | Default | Meaning |
| --- | --- | --- |
| `BACKEND` | `docker` | `docker` or `incus` |
| `DECOY_IMAGE` | `debian:12` | Image used for decoys |
| `MAX_CONTAINERS` | `2` | Most decoys alive at once. Allocation beyond it returns `pool_empty` (503). Same value as `limits.max_containers` in A's `gate.yaml` |
| `DECOY_NETWORK` | unset (default bridge) | Docker network to attach decoys to (compose can pass an internal one) |
| `EVIDENCE_DIR` | `/tmp/honey-evidence` | Where `destroy` saves the filesystem diff |
| `REDIS_URL` | unset | Redis for the `events` stream (compose sets it). Unset: events are logged only |

## Error codes

All backend errors return `{"error": {"code", "message", "retryable"}}`:

| Code | HTTP Status | Retryable |
| --- | --- | --- |
| `pool_empty` | `503` | `true` |
| `allocate_failed` | `502` | `true` |
| `not_found` | `404` | `false` |
| `path_invalid` | `422` | `false` |
| `path_exists` | `409` | `false` |
| `inject_failed` | `502` | `true` |
| `destroy_failed` | `500` | `true` |
| `list_failed` | `502` | `true` |
| `backend_unavailable` | `503` | `true` |
| `not_implemented` | `501` | `false` |

## Lifecycle events

Emitted on the `backend.events` logger as JSON lines (`session_id` and `door` are `null` for now):

- `container.allocated` (`container_id`, `reused`)
- `container.injected` (`container_id`, `path`, `mode`, `owner`)
- `container.diff_saved` (`container_id`, `location`)
- `container.destroyed` (`container_id`, `diff_saved`)
- `container.error` (`container_id`, `code`, `message`)

## Tests

```bash
pytest
```

- `tests/test_contract.py` — contract tests run twice via `tests/conftest.py`: against `FakeClient` (always) and against real Docker (skipped when no daemon is reachable). When `IncusBackend` is implemented, add it to the `backend` fixture; the same tests must pass unchanged.
- `tests/test_fake_only.py` — failure and concurrency/state-transition tests (failed remove recovery, `chown` rollback, `destroying` state, `list_containers` filtering).
- `tests/test_units_and_http.py` — pure unit tests (`validate_path`, `InjectRequest`, `build_tar`, timestamp parsing) and FastAPI `TestClient` HTTP tests (including `501` responses for `IncusBackend`).

Note: `FakeClient` executes Linux utilities (`sh`, `test`, `readlink`, `getent`, `stat`, `chown`, `ln`) against a temp directory, so running the full test suite expects a Linux environment.

## Rules taken from the Phase 0 spike

- `inject` always passes owner, group and mode explicitly (applied via tar headers and `chown -h`, rolling back created entries if `chown` fails). Never rely on defaults.
- Incus does not refuse to overwrite a file, so the backend checks the path first (`path_exists`).
- Created parent folders get the file's uid/gid and mode `0750`.
- `mtime` can be set. `ctime` and birth time cannot be backdated.
- Paths must be absolute, normalized, free of null bytes and `..`, and inside `/home`, `/opt`, `/var/www`, `/srv`, or `/tmp`. Paths that reach those folders through a symlink are refused, because the decoy filesystem is attacker-controlled.
- Setuid and setgid modes are refused (`^0?[0-7]{3}$`), and `owner`/`group` names cannot start with `-`.

## Known gaps

- Events are written to the log as JSON lines (D's envelope). Redis Streams integration comes later.
- `ssh_port` is always `22`, but the Docker stand-in has no `sshd` yet.
- Race: a file created inside the decoy between the existence check and the write is not detected.
