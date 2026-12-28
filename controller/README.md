# Controller

The controller is a FastAPI service that implements the **Backend contract**: the only way anything in the system touches a decoy container. The Edge (A) and the injector (C) call it over HTTP. They never talk to Docker or Incus directly.

| Operation | HTTP | Purpose |
| --- | --- | --- |
| allocate | `POST /allocate` | Give an identity a container (one per identity) |
| inject | `POST /containers/{id}/inject` | Add one file to a running container |
| report | `GET /containers/{id}/report` | State, uptime and resource counters |
| destroy | `DELETE /containers/{id}` | Save the filesystem diff, then delete |
| list | `GET /containers` | List live allocated containers |
| health | `GET /health` | Controller is up, and whether the runtime answers |

Two backends implement the same interface, chosen with `BACKEND`:

| `BACKEND` | What it is | Status |
| --- | --- | --- |
| `docker` (default) | Development stand-in. **Not a real decoy**: no init system, no sshd, no real isolation, no disk limit. Never use it for cage tests. | Complete |
| `incus` | Real Debian 12 system containers cloned from `golden-base` on ZFS. | `allocate`, warm pool, `inject`, `report`, `destroy`, `list` and the 2-hour backstop are implemented and verified on a real host |

---

## 1. Quick start (Docker, any Linux machine)

Use this to try the API without an Incus host. Python 3.12 or newer is required.

```bash
# 1. Docker must work for your user
sudo apt update && sudo apt install -y docker.io
sudo systemctl enable --now docker
sudo usermod -aG docker $USER && newgrp docker
docker run --rm hello-world            # must succeed before you continue

# 2. Clone and install (from the repo root)
git clone https://github.com/Toxkay/AI-Honeypot-Deception.git
cd AI-Honeypot-Deception
python3 -m venv .venv && source .venv/bin/activate
pip install -r controller/requirements.txt

# 3. Run (exactly one worker, from the repo root)
BACKEND=docker uvicorn controller.app.main:app --port 8000
```

In a second terminal:

```bash
curl -s localhost:8000/health
# {"status":"ok","backend":"docker","backend_ready":true}
```

Alternatives:

```bash
# with uv, from the repo root
uv sync
BACKEND=docker uv run uvicorn controller.app.main:app --port 8000

# with Docker Compose, from the repo root (also starts Redis)
docker compose up --build controller
```

Compose listens on `127.0.0.1:8000`, mounts `/var/run/docker.sock`, and writes diffs to `./evidence`.

> Always start uvicorn **from the repo root** with `controller.app.main:app`. The controller imports `common/` (D's event schema), which only resolves from there.

---

## 2. Run with Incus (real decoys)

### 2.1 Host requirements

- Incus 6.0 or newer, with the `incus` command available to the user that runs the controller.
- A ZFS storage pool.
- Bridge `incusbr0` (10.77.0.1/24, NAT and DNS off), ACL `decoy-acl`, and profile `decoy` (2 CPU, 1 GiB RAM, 512 processes, 5 GiB disk).
- An image with the alias **`golden-base`**: Debian 12, `sshd`, the accounts `deploy`, `admin`, `backup`, and a `/healthz` on port 80 that returns `ok`.
- The controller must run **on the Incus host**. `decoy-acl` lets the host (10.77.0.1) reach decoys on ports 22, 80 and 443, which the controller uses for its readiness checks.
- The default `EVIDENCE_DIR` is under `/var/lib`, so the simplest way is to run the controller with `sudo`.

Check the host before starting:

```bash
incus list                                  # incus works
incus image list | grep golden-base         # the image alias exists
incus profile list | grep decoy             # the profile exists
incus network show incusbr0                 # ipv4.nat should be false
```

### 2.2 Create a test key for the proxy

The controller installs the proxy's **public** key for `deploy`, `admin` and `backup`. For testing, make one:

```bash
ssh-keygen -t ed25519 -N '' -f ~/proxy_test_key
cat ~/proxy_test_key.pub                    # one line starting with ssh-ed25519
```

Keep it somewhere that survives a reboot (not `/tmp`).

### 2.3 Start the controller

From the repo root, with the virtualenv created in section 1:

```bash
sudo env BACKEND=incus \
  PROXY_PUBLIC_KEY="$(cat ~/proxy_test_key.pub)" \
  EVIDENCE_DIR=/var/lib/decoy-evidence \
  MAX_SESSION_SECONDS=7200 \
  .venv/bin/uvicorn controller.app.main:app --host 127.0.0.1 --port 8000
```

Notes:

- Use **one worker** (no `--workers`). Each worker would start its own pool and backstop threads.
- Call the venv's uvicorn by its full path, because `sudo` does not see your venv's `PATH`.
- Pass the variables with `sudo env ...`. Plain `sudo -E` is sometimes blocked by the sudo configuration.

### 2.4 Fill the pool

The backend is created on the **first request**, so the pool starts empty until then:

```bash
curl -s localhost:8000/health
# {"status":"ok","backend":"incus","backend_ready":true}
watch -n 2 incus list
```

Within about a minute you should see two `decoy-xxxxxxxx` containers running with an IP on `10.77.0.0/24`. These are the warm pool. If nothing appears, read the controller's terminal for `pool refill failed: ...` and see [Troubleshooting](#9-troubleshooting).

---

## 3. Try every operation

Set up shell variables once:

```bash
U=localhost:8000
H='content-type: application/json'
```

### allocate

```bash
curl -s -XPOST $U/allocate -H "$H" -d '{"identity_id":"demo-1"}'
# {"container_id":"decoy-3fa91c2e","ip":"10.77.0.3","ssh_port":22,"reused":false}
CID=decoy-3fa91c2e          # use your own container_id
```

A second call for the same `identity_id` returns the same container with `"reused": true`. With Incus it returns in well under a second when the pool has a warm container. On `reused: false` (Incus), the controller also refreshes `/opt/portal/data/sync_status.json` (`root:portal`, `0644`) with the current UTC time (`last_sync_at`); a failure logs and emits `container_error` (`operation: sync_status`) without failing allocation.

An optional `"credentials": [{"username": "deploy", "password": "..."}]` list may be sent in `POST /allocate` (usernames limited to `deploy`, `admin`, `backup`; non-empty password up to 128 chars with no newlines or null bytes). On Incus with `reused: false`, passwords are applied host-side via `chpasswd` over stdin (replacing the fixed bait password for that user inside that container only); if `chpasswd` fails, the controller fails closed (deletes the container, emits `container_error` with `operation: credentials`, and returns `502 allocate_failed`). On `reused: true`, `credentials` is ignored. Passwords are redacted from logs, events, error messages, and OpenAPI examples.

### inject

```bash
B64=$(printf 'db_password=Spring2026!\n' | base64)
curl -s -XPOST $U/containers/$CID/inject -H "$H" -d "{
  \"path\": \"/opt/backups/old/notes.txt\",
  \"content_b64\": \"$B64\",
  \"owner\": \"backup\", \"group\": \"backup\",
  \"mode\": \"0640\",
  \"mtime\": \"2026-11-01T09:00:00Z\"
}"
# {"ok":true,"path":"/opt/backups/old/notes.txt","mtime_set":true}
```

Check the result inside the container (Incus):

```bash
incus exec $CID -- stat -c '%a %U:%G %y %n' /opt/backups/old /opt/backups/old/notes.txt
# 750 backup:backup 2026-11-01 09:00:00 ... /opt/backups/old        (new folder: 0750)
# 640 backup:backup 2026-11-01 09:00:00 ... /opt/backups/old/notes.txt
```

Rules the backend enforces:

| Rule | Result |
| --- | --- |
| Path must be absolute, normalized, no `..`, no null byte, inside `/home`, `/opt`, `/var/www`, `/srv`, `/tmp` | otherwise `422 path_invalid` |
| Path reaches those folders through a symlink | `422 path_invalid` |
| Target already exists (including a dangling symlink) | `409 path_exists`, nothing is changed |
| Missing parent folders | created with the file's owner and group, mode `0750` |
| Content over 5 MiB (decoded) | `422 invalid_request` |
| Mode with setuid, setgid or sticky bits (`4755`, `2755`, `1777`) | `422 invalid_request` |
| Unknown container, a pool member, or one being destroyed | `404 not_found` |
| `mtime` | best effort, `mtime_set` says whether it applied. ctime and birth time **cannot** be backdated |

The caller should always send `owner`, `group` and `mode` explicitly.

### report

```bash
curl -s $U/containers/$CID/report
# {"container_id":"decoy-3fa91c2e","identity_id":"demo-1","state":"running",
#  "created_at":"2026-12-09T18:35:05+00:00","uptime_s":94,
#  "resources":{"cpu_pct":0.0,"mem_bytes":52232192,"disk_bytes":3338240,"processes":13}}
```

`state` is `starting`, `running`, `stopped` or `destroying`. Compare with `incus info $CID` (processes and memory should match).

### list

```bash
curl -s $U/containers
# {"containers":[{"container_id":"decoy-3fa91c2e","identity_id":"demo-1","ip":"10.77.0.3","state":"running","created_at":"..."}]}
```

Only allocated, running containers appear. Warm pool members, stopped and destroying containers are not listed.

### destroy

```bash
incus exec $CID -- touch /root/proof.txt        # make a change so the diff has content
curl -s -XDELETE $U/containers/$CID
# {"destroyed":true,"diff_saved":true}
```

Order of work: mark `destroying` (new injects get `not_found`), save the filesystem diff to `EVIDENCE_DIR/<container_id>.diff.json`, delete (even if the diff failed, then `diff_saved` is `false`), emit `container_destroyed`.

It is idempotent. A second `DELETE` returns `{"destroyed":true,"diff_saved":false}` and emits no second event.

The evidence file is readable by root only:

```bash
sudo ls /var/lib/decoy-evidence/
sudo grep -E 'proof.txt|notes.txt' /var/lib/decoy-evidence/$CID.diff.json
```

For an emergency teardown bypassing the API, use `./deploy/kill_switch.sh <decoy-xxxxxxxx>` or `./deploy/kill_switch.sh --all`. It runs `incus delete -f` directly, so it **skips saving the diff** (evidence for a killed session is lost), and `--all` also deletes warm pool containers (which the controller refills automatically).

### 2-hour backstop (Incus)

The controller destroys any allocated container older than `MAX_SESSION_SECONDS` (default 7200) on its own, without any API call. A thread checks every 60 seconds. It also retries destroys that failed earlier (containers stuck in `destroying`). The allocation time is stored on the container, so this survives a controller restart.

To test it quickly, restart the controller with `MAX_SESSION_SECONDS=60` (the minimum), allocate a container, and wait about 2 minutes. The container disappears, a new `.diff.json` appears, and the log shows `backstop: destroying decoy-...`. Restart with the normal value afterwards.

---

## 4. Settings

| Variable | Backend | Default | Meaning |
| --- | --- | --- | --- |
| `BACKEND` | both | `docker` | `docker` or `incus` |
| `MAX_CONTAINERS` | both | `2` | Most allocated decoys alive at once (warm pool members do not count). More returns `pool_empty` (503). Same value as `limits.max_containers` in A's `gate.yaml` |
| `REDIS_URL` | both | unset | Redis for the `events` stream, e.g. `redis://127.0.0.1:6379`. Unset: events are logged only |
| `EVIDENCE_DIR` | both | Docker `/tmp/honey-evidence`, Incus `/var/lib/decoy-evidence` | Where destroy saves the diff |
| `DECOY_IMAGE` | docker | `debian:12` | Image for Docker decoys |
| `DECOY_NETWORK` | docker | unset | Docker network to attach decoys to |
| `PROXY_PUBLIC_KEY` | incus | **required** | The proxy's OpenSSH public key, one line (`ssh-ed25519 ...`). Installed for `deploy`, `admin`, `backup` |
| `MAX_SESSION_SECONDS` | incus | `7200` | Hard cap for the backstop. Minimum 60 |
| `RESOURCES_INTERVAL_SECONDS` | incus | `30` | Interval between `container_resources` events for allocated containers. Minimum 5 |
| `POOL_SIZE` | incus | `2` | Warm containers kept ready (0 or more) |
| `GOLDEN_IMAGE` | incus | `golden-base` | Incus image to clone |
| `DECOY_PROFILE` | incus | `decoy` | Incus profile for clones |
| `INCUS_BIN` | incus | `incus` | Path to the incus binary (set it if root cannot find `incus`) |
| `ZFS_BIN` | incus | `zfs` | Path to the zfs binary for host-side overlay diff |
| `ZFS_POOL` | incus | `warm-pool` | ZFS pool hosting decoy containers (`<ZFS_POOL>/containers/<id>@snapshot-alloc`) |

---

## 5. Errors

All errors use one format:

```json
{"error": {"code": "path_exists", "message": "...", "retryable": false}}
```

| Code | HTTP | Retryable | When |
| --- | --- | --- | --- |
| `pool_empty` | 503 | yes | At `MAX_CONTAINERS`, or no warm container and building one failed |
| `allocate_failed` | 502 | yes | Created but did not become reachable (a half-built container is deleted) |
| `not_found` | 404 | no | Unknown container ID, a pool member, or one being destroyed |
| `path_invalid` | 422 | no | Not absolute, `..`, not normalized, outside the roots, or through a symlink |
| `path_exists` | 409 | no | Target already exists |
| `inject_failed` | 502 | yes | The push or a follow-up step failed (partial work is removed) |
| `destroy_failed` | 500 | yes | Delete failed after 3 attempts |
| `list_failed` | 502 | yes | The runtime could not list containers |
| `backend_unavailable` | 503 | yes | Docker or Incus is not reachable |
| `invalid_request` | 422 | no | The request body failed validation (bad mode, bad base64, over 5 MiB, bad owner name) |
| `not_implemented` | 501 | no | Not used by the current backends |

A caller (the gate) must treat any non-2xx answer from `/allocate` as failure and keep the gate closed.

---

## 6. Events

Events use D's envelope (`common/EVENTS.md`, `schema_version` `"1.0"`, `door` `"internal"`, `session_id` `null`). They are validated with `common.events.Event` before sending.

| Event | Published to Redis | Payload |
| --- | --- | --- |
| `container_allocated` | yes | `container_id`, `reused` |
| `container_destroyed` | yes | `container_id`, `diff_saved` |
| `container_error` | yes | `container_id`, `operation` (`destroy`, `save_diff`, `refill`, `inject`, `credentials`, `sync_status`), `message` (sanitized, max 200 chars) |
| `container_resources` | yes | `container_id`, `cpu_pct`, `mem_bytes`, `disk_bytes`, `processes` |
| injected, diff saved | **no, log only** (D has no types for them yet) | logged on the `backend.events` logger |

Events go to the Redis stream `events` (one field, `data`, holding the JSON) when `REDIS_URL` is set. Without it they are only logged, so development needs no Redis. If Redis is down, the problem is logged and the container operation still succeeds.

To watch them:

```bash
sudo apt install -y redis-server
# restart the controller with REDIS_URL=redis://127.0.0.1:6379, then:
redis-cli XREVRANGE events + - COUNT 5
```

---

## 7. Tests

Run from the repo root with the virtualenv active:

```bash
python -m pytest controller -q
```

Linux is required (the Docker fake runs real `sh`, `stat`, `chown`, `ln` against a temp folder). No Docker or Incus is needed for the default run.

| File | What it covers |
| --- | --- |
| `tests/test_contract.py` | The contract, run against a fake Docker, real Docker (skipped without a daemon) and real Incus (with `RUN_INCUS_TESTS=1`) |
| `tests/test_fake_only.py` | Failure paths, rollback, concurrency and state transitions |
| `tests/test_units_and_http.py` | Path and request validation, plus HTTP tests with `TestClient` |
| `tests/test_events.py` | D's envelope and the Redis publisher |
| `tests/test_incus_task5.py` | `inject`, `report`, `destroy`, `list` and the backstop on Incus, against an in-memory fake `incus` (no host needed) |

The fake tests prove the logic, not the real host. Verify on Incus with the commands in section 3.

To include Incus, stop the controller, destroy allocated decoys, then run with `sudo env RUN_INCUS_TESTS=1 PROXY_PUBLIC_KEY="..." .venv/bin/python -m pytest controller/tests/test_contract.py`.

---

## 8. How it works

**Pool and allocation (Incus).** A background thread keeps `POOL_SIZE` containers warm. Each is cloned from `golden-base`, started, gets the proxy key, answers on SSH (banner) and `GET /healthz` (`ok`) before it counts as ready. `POST /allocate` takes a lock, then returns the identity's existing container (`reused: true`), or refuses with `pool_empty` at the maximum, or claims a warm container (re-checking SSH and `/healthz`), or builds one on demand (about 4 to 5 seconds) if the pool is empty. A claim wakes the refill thread.

**State lives on the containers**, so a restart needs no database:

| Config key | Values |
| --- | --- |
| `user.pool` | `creating`, `warm`, `allocated`, `destroying` |
| `user.identity_id` | the identity that owns the container |
| `user.allocated_at` | when it was allocated (the backstop reads this) |

On start the controller deletes containers left at `creating` by a crashed build and adopts the warm ones. Only names matching `decoy-[0-9a-f]{8}` are ever touched, so other instances (such as `golden-build`) are ignored.

**Diff evidence.** On `allocate` (`reused: false`), the controller takes an `alloc` snapshot after credential and `sync_status.json` setup. On destroy, it runs host-side `zfs diff -H <ZFS_POOL>/containers/<id>@snapshot-alloc` outside the decoy, recording `added`, `modified`, `deleted`, and `renamed` files under `rootfs/`. Non-rootfs metadata (`backup.yaml`, `(on_delete_queue)`), `/run`, the system journal, and systemd's private temp folders are skipped.

**Everything runs from the host.** Nothing is installed inside the decoy. `inject` uses `incus file push` and `incus exec`, with `--uid`, `--gid` and `--mode` always passed.

---

## 9. Troubleshooting

| Symptom | Fix |
| --- | --- |
| `env: 'uvicorn': No such file or directory` under `sudo` | `sudo` ignores your venv. Use `.venv/bin/uvicorn` |
| `ModuleNotFoundError` | Activate the venv and run `pip install -r controller/requirements.txt`. The `docker` package is needed even with `BACKEND=incus` |
| `ModuleNotFoundError: common` or `controller` | Start uvicorn from the **repo root** with `controller.app.main:app` |
| `/health` says `"backend":"docker"` | `BACKEND=incus` was not set in the shell that started uvicorn (with `sudo`, pass it via `sudo env ...`) |
| Incus pool stays empty | The pool starts on the first request. Run `curl localhost:8000/health`, then read the terminal for `pool refill failed: ...` |
| `cannot run incus` | Root cannot find `incus`. Add `INCUS_BIN=/usr/bin/incus` (use the output of `which incus`) |
| `PROXY_PUBLIC_KEY must be one OpenSSH public key line` | The variable is empty or unset. It must be one line starting with `ssh-ed25519 `, `ssh-rsa ` or `ecdsa-sha2-`. A key under `/tmp` is lost on reboot |
| Pool refill times out waiting for `/healthz` or sshd | Start a clone by hand and check `curl http://<ip>/healthz` and `ssh` to it. Check that `golden-base` is the final image, not `golden-build` |
| `diff_saved` is `false` | Check that the controller can write to `EVIDENCE_DIR` (run it with `sudo`). The controller log gives the reason. It is also `false` if the container was already gone |
| `Permission denied` reading an evidence file | The controller wrote it as root. Read it with `sudo` |
| `address already in use` | `ss -ltnp \| grep :8000`, then pick another port |
| Docker: `permission denied` on the socket | `sudo usermod -aG docker $USER && newgrp docker` |
| A container is left over after a test | `incus delete -f decoy-xxxxxxxx` (or `DELETE` it through the API) |

---

## 10. Known gaps

- `ssh_port` is always 22, but the Docker stand-in has no sshd.
- Race: a file created inside the decoy between the existence check and the write is not detected.
- ctime and birth time cannot be backdated (documented limit).
- The controller has **no authentication** and must not be bound to a public interface. Error messages from `allocate_failed` can include the failed `incus` command, so do not forward them outside the internal network.
- Running the controller inside Docker Compose with `BACKEND=incus` is not set up (it needs the host's Incus socket and the `10.77.0.0/24` network). Run it on the host.
- The Incus pool starts empty until the first request (for example `GET /health`).
- All decoys share the SSH host key from `golden-base`, so two attackers comparing fingerprints could tell they hit copies. A later fix is to generate keys per container (agree with A first if the proxy pins the key).
- Decoys share the host kernel, so `uname` and the login banner show the host's Ubuntu kernel on a Debian system.

---

## 11. Layout

```
controller/
  app/
    main.py                  FastAPI app factory, routes, error handlers (backend is created on the first request)
    models.py                Request and response schemas, input validation
    errors.py                BackendError and the contract error codes
    paths.py                 Path allowlist validation, decoy-<8 hex> id check
    events.py                Lifecycle events in D's envelope, Redis publisher
    backends/
      base.py                The Backend interface
      docker_backend.py      Development stand-in
      incus_backend.py       Real decoys: pool, allocate, inject, report, destroy, list, backstop
  contracts/                 Backend contract and container layout (copies of the Notion pages)
  tests/                     See section 7
  requirements.txt
  Dockerfile
```