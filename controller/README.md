# Controller (Backend contract, Docker stand-in)

FastAPI service that implements the four requests of the Backend contract
(`allocate`, `inject`, `report`, `destroy`). `BACKEND=docker` is the development
stand-in. `BACKEND=incus` is built in Phase 1 (it answers 501 for now).

Docker version is NOT a real decoy: no init system, no sshd, no real isolation, no disk
limit. Never use it for cage tests.

## Run

```bash
sudo apt update
sudo apt install -y docker.io docker-compose-v2
sudo systemctl enable --now docker
sudo usermod -aG docker $USER && newgrp docker
docker run --rm hello-world        # must succeed before retrying the controller
Open http://localhost:8000/docs to try the requests in the browser.
 ```

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
BACKEND=docker uvicorn app.main:app --port 8000
```

```bash
curl -s -X POST localhost:8000/allocate -H 'content-type: application/json' \
     -d '{"identity_id":"demo-1"}'
# {"container_id":"decoy-3fa91c2e","ip":"172.17.0.2","ssh_port":22,"reused":false}

B64=$(printf 'db pass hunter 2\n' | base64)
curl -s -X POST localhost:8000/containers/decoy-3fa91c2e/inject -H 'content-type: application/json' \
     -d "{\"path\":\"/home/notes.txt\",\"content_b64\":\"$B64\",\"mode\":\"0600\",
          \"owner\":\"1001\",\"group\":\"1001\",\"mtime\":\"2026-10-12T09:14:00Z\"}"

curl -s localhost:8000/containers/decoy-3fa91c2e/report
curl -s -X DELETE localhost:8000/containers/decoy-3fa91c2e
```

## Settings (environment variables)

| Variable | Default | Meaning |
| --- | --- | --- |
| `BACKEND` | `docker` | `docker` or `incus` |
| `DECOY_IMAGE` | `ubuntu:24.04` | Image used for decoys |
| `DECOY_NETWORK` | unset (default bridge) | Docker network to attach decoys to (compose can pass an internal one) |
| `EVIDENCE_DIR` | `/tmp/honey-evidence` | Where `destroy` saves the filesystem diff |

## Tests

```bash
pytest
```

The same contract tests (`tests/test_contract.py`) run twice: against a fake Docker
(always) and against real Docker (skipped when no daemon is reachable). When
`IncusBackend` exists, add it to the `backend` fixture in `tests/conftest.py`. The
same tests must pass unchanged.

## Rules taken from the Phase 0 spike

- `inject` always passes owner, group and mode explicitly. Never rely on defaults.
- Incus does not refuse to overwrite a file, so the backend checks the path first (`path_exists`).
- Created parent folders get the file's uid/gid and mode `0750`.
- mtime can be set. ctime and birth time cannot be backdated.
- Paths must be absolute, normalized and inside `/home /opt /var/www /srv /tmp`.
  Paths that reach those folders through a symlink are refused, because the decoy filesystem is attacker-controlled.
- Setuid and setgid modes are refused.

## Known gaps

- Events are written to the log as JSON lines (D's envelope). Redis comes later.
- `ssh_port` is always 22, but the Docker stand-in has no sshd yet.
- `report` can return `stopped` for a container that exited (not in the contract's list).
- Race: a file created inside the decoy between the existence check and the write is not detected.
