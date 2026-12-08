# Controller (Backend contract)

FastAPI service (`app.main:app`) that implements the Backend contract
(`allocate`, `inject`, `report`, `destroy`, `list_containers`) plus `/health`.
There are two backends, picked with `BACKEND`:

- `docker` (default) is a development stand-in.
- `incus` runs real decoys. Phase 1 status: `allocate` and the warm pool are
  done. The other four methods still raise `NotImplementedError` and answer
  HTTP `501`.

The Docker stand-in is NOT a real decoy: no init system, no `sshd`, no real
isolation, and no disk limit (containers are created with `1g` memory limit,
`2` CPUs, `512` PIDs limit, and `sleep infinity`). Never use it for cage tests.

## Layout

- `app/main.py` — FastAPI app factory (`create_app`), HTTP routes, and error handlers. The backend is created on the first request, under a lock
- `app/models.py` — Pydantic request/response schemas and input validation
- `app/errors.py` — `BackendError` and contract error codes
- `app/paths.py` — path normalization/allowlist validation and `decoy-<8 hex>` ID check
- `app/events.py` — lifecycle events in D's envelope (`schema_version` `"1.0"`, `door` `internal`). Only `container_allocated` and `container_destroyed` are published, to the Redis stream `events` when `REDIS_URL` is set; other events are log-only until D adds their types
- `app/backends/base.py` — `Backend` `Protocol` interface
- `app/backends/docker_backend.py` — `DockerBackend` development stand-in
- `app/backends/incus_backend.py` — `IncusBackend`: `allocate` and the warm pool are implemented; `inject`, `report`, `destroy` and `list_containers` are stubs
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

### Incus (real decoys, on the Incus host)

Needs the host described in [Incus backend](#incus-backend). From the repo root,
with the virtualenv active and the dependencies installed:

```bash
export BACKEND=incus
export PROXY_PUBLIC_KEY="$(cat /path/to/proxy.pub)"
uvicorn controller.app.main:app --host 127.0.0.1 --port 8000
curl -s localhost:8000/health      # must say "backend":"incus"; this also fills the pool
```

- Use exactly one worker (no `--workers`), because each worker would start its own pool refill thread.
- If the port is taken (`address already in use`), find the owner with `ss -ltnp | grep :8000` and pick another port.

## API

| Method & Path | Purpose |
| --- | --- |
| `GET /health` | Service status, active `BACKEND` name, and whether the runtime answers (`backend_ready`). Status is `degraded` with a `detail` when it does not |
| `POST /allocate` | Allocate or reuse a running decoy for `identity_id` (1–200 chars); replaces stale non-running containers |
| `POST /containers/{container_id}/inject` | Inject a base64 file (max 5 MiB) with explicit `mode`, `owner`, `group`, and optional ISO 8601 `mtime` |
| `GET /containers` | List currently running managed decoys (excludes stopped, unmanaged, and destroying containers) |
| `GET /containers/{container_id}/report` | Return container state, timestamps, uptime, and CPU/memory/disk/PID stats |
| `DELETE /containers/{container_id}` | Idempotent teardown: marks destroying, saves `c.diff()` to `<EVIDENCE_DIR>/<container_id>.diff.json`, then force-removes |

With `BACKEND=incus`, only `/health` and `/allocate` work for now. The other
routes answer `501 not_implemented`.

### Example requests

```bash
curl -s localhost:8000/health
# {"status":"ok","backend":"docker","backend_ready":true}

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

| Variable | Backend | Default | Meaning |
| --- | --- | --- | --- |
| `BACKEND` | both | `docker` | `docker` or `incus` |
| `MAX_CONTAINERS` | both | `2` | Docker: most decoys alive at once. Incus: most **allocated** containers running at once (warm ones in the pool do not count). Allocation beyond it returns `pool_empty` (503). Same value as `limits.max_containers` in A's `gate.yaml` |
| `REDIS_URL` | both | unset | Redis for the `events` stream (compose sets it). Unset: events are logged only |
| `DECOY_IMAGE` | docker | `debian:12` | Image used for decoys |
| `DECOY_NETWORK` | docker | unset (default bridge) | Docker network to attach decoys to (compose can pass an internal one) |
| `EVIDENCE_DIR` | docker | `/tmp/honey-evidence` | Where `destroy` saves the filesystem diff (Incus will use it once its `destroy` exists) |
| `PROXY_PUBLIC_KEY` | incus | none, **required** | The proxy's OpenSSH public key, one line (`ssh-ed25519 ...`). Installed for `deploy`, `admin` and `backup` |
| `POOL_SIZE` | incus | `2` | Warm containers kept ready (0 or more) |
| `GOLDEN_IMAGE` | incus | `golden-base` | Incus image to clone |
| `DECOY_PROFILE` | incus | `decoy` | Incus profile applied to clones |
| `INCUS_BIN` | incus | `incus` | Path to the `incus` binary |

## Incus backend

Real decoys: Debian 12 system containers cloned from the `golden-base` image on
a ZFS pool.

### Host requirements

- Incus 6.0 or newer, and a user who can run `incus` without `sudo`
- ZFS storage pool `warm-pool`
- Bridge `incusbr0` (`10.77.0.1/24`, NAT and DNS off), ACL `decoy-acl`, and the
  `decoy` profile (2 CPU, 1 GiB RAM, 512 processes, 5 GiB disk)
- The `golden-base` image, with `sshd` and a placeholder `/healthz` on port 80 that returns `ok`
- The controller must run on the host. `decoy-acl` lets the host (`10.77.0.1`)
  reach decoys on ports 22, 80 and 443, which the controller uses for its readiness checks

### How `allocate` works

1. A background thread keeps `POOL_SIZE` containers **warm**. Each is cloned
   from `golden-base`, started, has the proxy public key installed, and answers
   on SSH (banner) and `GET /healthz` (`ok`) before it counts as ready.
2. `POST /allocate` takes a lock, then:
   - returns the identity's existing container with `reused: true`, or
   - refuses with `pool_empty` if `MAX_CONTAINERS` allocated containers are running, or
   - claims a warm container (after re-checking SSH and `/healthz`), or builds
     one on demand if the pool is empty (about 4 to 5 s).
3. A claim wakes the refill thread, which builds the replacement.

State lives on the containers, so a restart needs no database:

| Config key | Values |
| --- | --- |
| `user.pool` | `creating` (being built), `warm` (ready), `allocated` (in use) |
| `user.identity_id` | the identity that owns an `allocated` container |

On start the controller deletes containers left at `creating` by a crashed
build and adopts the `warm` ones. Only names matching `decoy-[0-9a-f]{8}` are
ever touched, so other instances (such as `golden-build`) are ignored.

### Errors from `/allocate`

| Code | HTTP | When |
| --- | --- | --- |
| `pool_empty` | 503 | `MAX_CONTAINERS` allocated containers are already running |
| `allocate_failed` | 502 | Building or claiming a container failed (a half-built container is deleted) |
| `backend_unavailable` | 503 | `incus` cannot be run or reached; `/health` shows `degraded` |

### Troubleshooting

- `ModuleNotFoundError`: activate the virtualenv and run `pip install -r requirements.txt`. The `docker` package is needed even with `BACKEND=incus`.
- A script outside the repo cannot import `controller`: run it with `PYTHONPATH=.` from the repo root.
- `/health` says `"backend":"docker"`: you reached a different server, or `BACKEND=incus` was not exported in the shell that started uvicorn.
- `PROXY_PUBLIC_KEY must be one OpenSSH public key line`: the variable is empty or unset. A key kept under `/tmp` is lost on reboot.
- An allocated container stays after a test: delete it with `incus delete -f decoy-xxxxxxxx` until `destroy` is implemented.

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

Logged on the `backend.events` logger as JSON lines:

- `container.allocated` (`container_id`, `reused`)
- `container.injected` (`container_id`, `path`, `mode`, `owner`)
- `container.diff_saved` (`container_id`, `location`)
- `container.destroyed` (`container_id`, `diff_saved`)
- `container.error` (`container_id`, `code`, `message`)

Only `container.allocated` and `container.destroyed` are published, as D's
`container_allocated` and `container_destroyed` (`door` `internal`,
`session_id` `null`), to the Redis stream `events` when `REDIS_URL` is set.
The others are log-only.

## Tests

```bash
pytest
```

- `tests/test_contract.py` — contract tests run twice via `tests/conftest.py`: against `FakeClient` (always) and against real Docker (skipped when no daemon is reachable). When `IncusBackend` is implemented, add it to the `backend` fixture; the same tests must pass unchanged.
- `tests/test_fake_only.py` — failure and concurrency/state-transition tests (failed remove recovery, `chown` rollback, `destroying` state, `list_containers` filtering).
- `tests/test_units_and_http.py` — pure unit tests (`validate_path`, `InjectRequest`, `build_tar`, timestamp parsing) and FastAPI `TestClient` HTTP tests.

Note: `FakeClient` executes Linux utilities (`sh`, `test`, `readlink`, `getent`, `stat`, `chown`, `ln`) against a temp directory, so running the full test suite expects a Linux environment.

## Rules taken from the Phase 0 spike

- `inject` always passes owner, group and mode explicitly (applied via tar headers and `chown -h`, rolling back created entries if `chown` fails). Never rely on defaults.
- Incus does not refuse to overwrite a file, so the backend checks the path first (`path_exists`).
- Created parent folders get the file's uid/gid and mode `0750`.
- `mtime` can be set. `ctime` and birth time cannot be backdated.
- Paths must be absolute, normalized, free of null bytes and `..`, and inside `/home`, `/opt`, `/var/www`, `/srv`, or `/tmp`. Paths that reach those folders through a symlink are refused, because the decoy filesystem is attacker-controlled.
- Setuid and setgid modes are refused (`^0?[0-7]{3}$`), and `owner`/`group` names cannot start with `-`.

## Known gaps

- `ssh_port` is always `22`, but the Docker stand-in has no `sshd`.
- Race: a file created inside the decoy between the existence check and the write is not detected.
- Incus: `inject`, `report`, `destroy` and `list_containers` are not implemented, so there is no diff evidence, no 2-hour backstop timer, and allocated containers must be deleted by hand.
- Incus: the controller has no authentication and must not be bound to a public interface. Error messages from `allocate_failed` include the failed `incus` command, so do not forward them outside the internal network.
- Incus: running the controller inside Docker Compose is not set up yet. It needs access to the host's Incus socket and the `10.77.0.0/24` network, so run it on the host for now.
- Incus: the pool starts empty until the first request (for example `GET /health`).