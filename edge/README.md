# Edge Proxies & Live `decoy-host` Testing Guide

Guide to how Security A's Edge proxies (`edge/ssh_proxy.py` and
`edge/web_proxy.py`), Gate (`edge/gate.py`), and Registry (`registry/main.py`)
work together with Security B's `BACKEND=incus` controller inside `decoy-host`.

*(For the initial KVM/libvirt Ubuntu 24.04 VM setup and ZFS/Incus baseline, see
`edge/docs/INCUS_DEV_SETUP.md`. Additional architecture/spike/request notes
live in `edge/CONTRACTS.md`, `edge/docs/SPIKE.md`, and `edge/docs/REQUESTS.md`.)*

---

## 1. Architecture & Request Flow

```text
Attacker / Tester
   ├──► SSH (:2222)  ──► edge/ssh_proxy.py  ──┐
   │                                          ├──► edge/gate.py + edge/gate.yaml
   └──► HTTP (:8080) ──► edge/web_proxy.py  ──┤       │
                                              │       ├──► Registry (:8001, registry.db)
                                              │       └──► Controller (:8000, BACKEND=incus)
                                              │                  │
                                              └──► Redis (:6379, stream "events")
                                                                 │
                                                                 ▼
                                              decoy-<id> on incusbr0 (10.77.0.x)
                                                - SSH :22 (proxy Ed25519 key auth)
                                                - HTTP :80 (decoy portal /healthz)
```

### Key Invariants Enforced at the Edge

1. **Zero allocation before auth passes:** Web probes (`/robots.txt`, `GET /login`,
   404 paths, unauthenticated redirects to `/login`), `GET /.env`, `root` login
   attempts, and failed passwords never call `POST /allocate`.
2. **Idempotent `/.env` credential issuance:** `GET /.env` calls Registry
   `POST /credentials/issue` (persisting to `registry.db` **before** returning the
   response), sets cookie `vessara_vid`, and returns the same 14-character
   `deploy` password on repeat fetches. That credential works on both Web and SSH
   with `links_identity: true`.
3. **Terminate and re-originate on SSH:** `edge/ssh_proxy.py` presents one fixed,
   persistent Ed25519 host key (`0600`) and banner (`OpenSSH_9.2p1 Debian-2+deb12u3`)
   to attackers, checks passwords via `Gate`, and opens a second SSH hop to
   `container.ip:container.ssh_port` using the proxy's internal Ed25519 key
   (`PROXY_CLIENT_KEY_PATH`).
4. **Teardown + expiry on session end:** Closing the SSH connection, hitting
   `GET /logout` on Web, or exceeding `idle_timeout_s` / `hard_cap_s` triggers
   `Gate.end_session(...)` → `DELETE /containers/{container_id}` (saving the
   container diff under `/var/lib/decoy-evidence/`) followed by
   `POST /identities/{identity_id}/expire` when no other active session shares
   that container.
5. **Event telemetry:** Both proxies and the Registry publish validated
   `common.events.Event` envelopes to Redis Stream `events` (field `data`) when
   `REDIS_URL` is configured.
6. **Tier 0 & strong-signal identity matching:** `edge/tier0.py` captures
   HASSH, SSH client banners, offered SSH public-key fingerprints, Web TLS/JA3
   fingerprints, `User-Agent`, and login/command timing (`likely_bot`).
   `edge/identity.py` merges identities **only** on strong signals
   (`generated_credential` or `ssh_pubkey`), flagging returning attackers
   (`is_returner: true`) when corroborated by at least one medium/weak signal
   (`web_cookie`, `hassh`, `tls_fingerprint`, `source_ip`, `user_agent`,
   `timing`). IP, User-Agent, HASSH, TLS, and `bait_fixed` never merge alone.

---

## 2. Files, Policy & Environment Variables

| Component | Entrypoint / Files | Key Notes |
| --- | --- | --- |
| Policy | `edge/gate.yaml`, `registry/policy.py` | 3 `bait_fixed` pairs (`admin`/`admin123`, `deploy`/`deploy2024`, `backup`/`backup`), `denied_users: [root]`, rate limit (>20 failures/60s → 900s block, `127.0.0.1` & `::1` exempt), `max_sessions_per_ip: 3`, `max_containers: 2`, idle `900s`, hard cap `7200s` (`1800s` for `bait_fixed`). |
| Registry | `registry/main.py`, `registry/API.md` | FastAPI + SQLite (`WAL`): `/health`, `/credentials/issue`, `/auth/check`, `/identities/{id}`, `/identities/{id}/expire`, `/identities/{id}/signals`. Env: `REGISTRY_DB_PATH`, `GATE_YAML_PATH`, `REDIS_URL`. |
| SSH Proxy | `edge/ssh_proxy.py` | AsyncSSH server. Env: `SSH_PROXY_HOST` (`0.0.0.0`), `SSH_PROXY_PORT` (`2222`), `SSH_HOST_KEY_PATH` (`edge/keys/ssh_host_ed25519_key`), `PROXY_CLIENT_KEY_PATH` (`edge/keys/proxy_client_ed25519_key`), `SSH_SERVER_BANNER`, `REGISTRY_URL`, `CONTROLLER_URL`, `REDIS_URL`, `BRAIN_HEALTH_URL`. |
| Web Proxy | `edge/web_proxy.py`, `edge/templates/` | aiohttp bait + reverse proxy (`Server: nginx/1.22.1`). Env: `WEB_PROXY_HOST` (`0.0.0.0`), `WEB_PROXY_PORT` (`8080`), `WEB_TEMPLATES_DIR` (`edge/templates`), `WEB_STATIC_DIR`, `CONTAINER_HTTP_PORT` (`80`), `WEB_SERVER_HEADER`, `REGISTRY_URL`, `CONTROLLER_URL`, `REDIS_URL`, `BRAIN_HEALTH_URL`. |
| Brain Guard | `edge/brain_guard.py` | Optional `BRAIN_HEALTH_URL` monitor; terminates active SSH/Web sessions with `session_ended(reason="brain_error")` after consecutive health-check failures. |
| Tier 0 & Identity | `edge/tier0.py`, `edge/identity.py` | Captures HASSH, offered SSH pubkeys, Web TLS/JA3 + `User-Agent`, login/command cadence (`likely_bot`), and strong/medium/weak identity matching (`is_returner`). |
| Event Helpers | `edge/events.py` | Publishes all 10 Edge/Registry event types (`ssh_auth_attempt`, `ssh_command`, `web_request`, `web_post_body`, `credential_issued`, `session_started`, `session_ended`, `gate_decision`, `capacity_denied`, `ip_blocked`) to Redis Stream `events`. |
| Containers | `edge/Dockerfile`, `registry/Dockerfile` | uv-based images matching `observability/Dockerfile`. `registry` exposes `:8001`; `edge` exposes `:2222`/`:8080` and runs `python -m edge.web_proxy` by default (override command with `["python", "-m", "edge.ssh_proxy"]` for the SSH proxy). |

---

## 3. Quick Automated Tests (No VM Needed)

From the repo root on your host machine:

```bash
uv run pytest edge registry common brain -v
```

These tests under `edge/tests/` and `registry/tests/` use in-process mock
SSH/HTTP backends and an in-memory Redis sink to cover `Gate`, `Registry`, Tier 0
extraction, strong/medium/weak identity matching, `ssh_proxy`, `web_proxy`,
`Web /.env -> SSH` linking, timeouts, `brain_error` teardown, and front-door
red-team invariants (`edge/tests/test_redteam.py`).

Cross-component Phase 3 integration tests live in
`edge/tests/test_integration_phase3.py`, verifying Edge/Registry →
`observability/ingest.py` (`sessions.db`, `seen_ledger`, honeytoken alerts),
`edge/brain_guard.py` ↔ `brain/api.py` (`GET /health`), and
`edge/web_proxy.py` ↔ the real Flask decoy portal (skipped when `flask` is not
installed locally).

---

## 4. Running Live Against `decoy-host` (`BACKEND=incus`)

Because `incusbr0` has `ipv4.routing=false` and `decoy-acl` only permits traffic
from `10.77.0.1` into containers (`TCP 22, 80, 443`), **run the Edge proxies
inside `decoy-host`** so they can connect directly to `10.77.0.x`.

### 4.1 Boot `decoy-host` and Sync Your Repo (Arch Host)

```bash
# Start VM and confirm IP
virsh -c qemu:///system start decoy-host
virsh -c qemu:///system domifaddr decoy-host   # expected: 192.168.122.110

# Sync local repo to /home/ubuntu/AI-Honeypot-Deception inside decoy-host
tar -C /home/sonosy/Projects/AI-Honeypot-Deception \
  --exclude='.venv' --exclude='.git' --exclude='__pycache__' \
  --exclude='evidence' --exclude='*.db*' \
  --exclude='.pytest_cache' --exclude='.ruff_cache' \
  --exclude='edge/keys' \
  -cf - . \
| ssh -i ~/.ssh/id_rsa ubuntu@192.168.122.110 'tar -C /home/ubuntu/AI-Honeypot-Deception -xf -'
```

### 4.2 First-Time Dependencies Inside `decoy-host`

*(Already installed on the tested VM; re-run only if you reverted to
`clean-incus-base`.)*

```bash
ssh -i ~/.ssh/id_rsa ubuntu@192.168.122.110
cd /home/ubuntu/AI-Honeypot-Deception

.venv/bin/pip install asyncssh aiohttp pyyaml redis httpx fastapi uvicorn pydantic
sudo apt-get update && sudo apt-get install -y redis-server
redis-cli ping   # PONG
```

### 4.3 Start All Four Services Inside `decoy-host`

Open four terminals (or run in background with logs under `/tmp/phase1-test/`):

**Terminal 1 — Controller (`BACKEND=incus`, single worker, port `8000`):**

```bash
cd /home/ubuntu/AI-Honeypot-Deception
sudo env BACKEND=incus \
  PROXY_PUBLIC_KEY="$(cat /home/ubuntu/proxy_test_key.pub)" \
  EVIDENCE_DIR=/var/lib/decoy-evidence \
  MAX_SESSION_SECONDS=7200 \
  INCUS_BIN=/usr/bin/incus \
  REDIS_URL=redis://127.0.0.1:6379/0 \
  .venv/bin/uvicorn controller.app.main:app --host 127.0.0.1 --port 8000
```

Wait until `curl -s http://127.0.0.1:8000/health` returns `"backend_ready":true`
and `sudo incus list` shows the 2 warm pool containers `RUNNING` with `10.77.0.x`
addresses.

**Terminal 2 — Registry (port `8001`):**

```bash
cd /home/ubuntu/AI-Honeypot-Deception
mkdir -p /tmp/edge-run
PYTHONPATH=. \
  REGISTRY_DB_PATH=/tmp/edge-run/registry.db \
  REDIS_URL=redis://127.0.0.1:6379/0 \
  .venv/bin/uvicorn registry.main:app --host 127.0.0.1 --port 8001
```

**Terminal 3 — Edge SSH Proxy (port `2222`):**

```bash
cd /home/ubuntu/AI-Honeypot-Deception
PYTHONPATH=. \
  SSH_PROXY_HOST=127.0.0.1 \
  SSH_PROXY_PORT=2222 \
  SSH_HOST_KEY_PATH=/tmp/edge-run/ssh_host_key \
  PROXY_CLIENT_KEY_PATH=/home/ubuntu/proxy_test_key \
  REGISTRY_URL=http://127.0.0.1:8001 \
  CONTROLLER_URL=http://127.0.0.1:8000 \
  REDIS_URL=redis://127.0.0.1:6379/0 \
  .venv/bin/python -m edge.ssh_proxy
```

**Terminal 4 — Edge Web Proxy (port `8080`):**

```bash
cd /home/ubuntu/AI-Honeypot-Deception
PYTHONPATH=. \
  WEB_PROXY_HOST=127.0.0.1 \
  WEB_PROXY_PORT=8080 \
  REGISTRY_URL=http://127.0.0.1:8001 \
  CONTROLLER_URL=http://127.0.0.1:8000 \
  REDIS_URL=redis://127.0.0.1:6379/0 \
  .venv/bin/python -m edge.web_proxy
```

*(Note: when running from `127.0.0.1`, loopback is listed under
`rate_limit.exempt_ips` in `edge/gate.yaml`. To test rate-limit blocking, connect
from a non-exempt IP or run `edge/tests/test_gate.py`.)*

---

## 5. Manual End-to-End Test Playbook (Inside `decoy-host`)

Use a 5th SSH shell inside `decoy-host` (`redis-cli DEL events` beforehand if
you want a clean event stream).

### Check 1 — Pre-allocation Web probes & failed logins allocate nothing

```bash
curl -i http://127.0.0.1:8080/robots.txt          # 200, Server: nginx/1.22.1
curl -i http://127.0.0.1:8080/login               # 200, static login HTML
curl -i http://127.0.0.1:8080/customers           # 302 Location: /login
curl -i http://127.0.0.1:8080/wp-admin            # 404
curl -i -XPOST http://127.0.0.1:8080/login -d 'username=root&password=root'     # 401
curl -i -XPOST http://127.0.0.1:8080/login -d 'username=admin&password=wrong'   # 401

curl -s http://127.0.0.1:8000/containers          # {"containers":[]}
```

### Check 2 — `GET /.env` issues an idempotent 14-char credential & allocates nothing

```bash
curl -c /tmp/cookies.txt -s http://127.0.0.1:8080/.env
curl -b /tmp/cookies.txt -s http://127.0.0.1:8080/.env   # identical DEPLOY_PASSWORD
curl -s http://127.0.0.1:8000/containers                 # still {"containers":[]}
```

Save the `DEPLOY_PASSWORD` printed above for Check 5.

### Check 3 — Failed SSH logins allocate nothing

```bash
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 2222 root@127.0.0.1
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 2222 admin@127.0.0.1  # wrong password
curl -s http://127.0.0.1:8000/containers                 # {"containers":[]}
```

### Check 4 — Bait-pair SSH reaches a real `systemd` container & saves diff on disconnect

```bash
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 2222 admin@127.0.0.1
# password: admin123
# Inside the container:
hostname
whoami
ps -p 1 -o comm=
touch /tmp/edge-bait-proof.txt
exit
```

Right after exiting:

```bash
curl -s http://127.0.0.1:8000/containers                 # {"containers":[]}
sudo ls -la /var/lib/decoy-evidence/
sudo grep 'edge-bait-proof.txt' /var/lib/decoy-evidence/decoy-*.diff.json
```

### Check 5 — Linked `/.env` credential works on SSH & expires on disconnect

Connect via SSH as `deploy` using the 14-character `DEPLOY_PASSWORD` from Check 2:

```bash
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 2222 deploy@127.0.0.1
# Inside the container:
hostname && whoami && touch /tmp/edge-env-proof.txt && exit
```

Verify teardown and expiry:

```bash
curl -s http://127.0.0.1:8000/containers                 # {"containers":[]}
sudo grep 'edge-env-proof.txt' /var/lib/decoy-evidence/decoy-*.diff.json

# Retrying SSH with the same /.env password must now be denied:
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 2222 deploy@127.0.0.1
```

### Check 6 — Authenticated Web proxy reaches container `/healthz` & tears down on `/logout`

```bash
curl -i -c /tmp/web_sess.txt -XPOST http://127.0.0.1:8080/login \
  -d 'username=admin&password=admin123'
# Note: B's placeholder portal only serves /healthz, so /login upstream returns 404,
# while Edge allocates the container and sets the vessara_edge_sid cookie.

curl -s http://127.0.0.1:8000/containers                 # 1 allocated container
curl -i -b /tmp/web_sess.txt http://127.0.0.1:8080/healthz   # 200 ok
curl -i -b /tmp/web_sess.txt http://127.0.0.1:8080/logout
curl -s http://127.0.0.1:8000/containers                 # {"containers":[]}
```

### Check 7 — Inspect events in Redis Stream `events`

```bash
redis-cli XLEN events
redis-cli XRANGE events - +
```

Expected event types across the playbook: `web_request`, `web_post_body`,
`credential_issued`, `ssh_auth_attempt`, `ssh_command`, `gate_decision`,
`session_started`, `session_ended`, `container_allocated`, and
`container_destroyed`.

---

## 6. Clean Shutdown & Troubleshooting

- **Stop services cleanly:** `Ctrl+C` the Web proxy, SSH proxy, Registry, and
  Controller inside `decoy-host`, remove `/tmp/edge-run` / `/tmp/cookies.txt` /
  `/tmp/web_sess.txt`, and confirm `sudo incus list </dev/null` has no leftover
  allocated containers.
- **Shut down the VM from your Arch host:**

```bash
virsh -c qemu:///system shutdown decoy-host
```

- **Why `GET /containers` returns `[]` even though `sudo incus list` shows 2 containers:**
  `GET /containers` intentionally hides idle `user.pool=warm` containers and only
  lists `user.pool=allocated` containers.
- **`DELETE /containers/{id}` timing:** Under `BACKEND=incus`, the controller
  saves the evidence diff and clears its allocated state slightly before
  `incus delete -f` completes and `Gate` calls `POST /identities/{id}/expire`. If
  you script a retry check right after disconnect, poll
  `GET /identities/{id}` on the Registry until `status` is `"expired"`.
- **Incus commands over non-interactive SSH:** Always pass `ssh -n` and `</dev/null`
  when calling `incus ...` non-interactively so the CLI does not block reading
  open stdin.
