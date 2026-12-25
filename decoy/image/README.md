# Golden-Base Packaging & Handoff Guide (Security C -> Security B & A)

Target container: `alex-app01.corp.vessara.com` (Debian 12, Python 3.11+, UTC).
Authoritative install manifest: `decoy/image/rootfs_manifest.json`.

---

## 1. Debian 12 Prerequisite (Security B)

Debian 12 ships a built-in system user `backup` with home `/var/backups` and shell
`/usr/sbin/nologin`, which causes `useradd -m -s /bin/bash backup` to fail silently
for that account. Before copying `/home/backup/*` or installing proxy SSH keys, run:

```bash
install -d -m 0750 -o backup -g backup /home/backup && cp -a /etc/skel/. /home/backup/ && chown -R backup:backup /home/backup && usermod -d /home/backup -s /bin/bash backup
```

Never pre-populate `~/.ssh/authorized_keys` inside `golden-base`; Security B's
controller installs `PROXY_PUBLIC_KEY` into `deploy`, `admin`, and `backup` at
container allocation.

---

## 2. Build Seeded Portal Data (Host-Side)

Run the deterministic seeder on the build host (keeping `manifest.json` **outside**
the container for World State):

```bash
uv run python -m decoy.image.build_seed \
  --db-path /tmp/golden-out/portal.db \
  --sync-status-path /tmp/golden-out/sync_status.json \
  --manifest-path /var/lib/vessara-world-state/manifest.json
```

Install the two generated files into `/opt/portal/data/` inside `golden-build`:

| Dest | Owner:Group | Mode | Notes |
| --- | --- | --- | --- |
| `/opt/portal/data/portal.db` | `root:portal` | `0440` | Read-only reporting mirror (`DELETE` journal mode) |
| `/opt/portal/data/sync_status.json` | `root:portal` | `0644` | Overwritten by B's controller on `reused == false` |

---

## 3. Deploy Portal App into `/opt/portal` (Strict Allowlist)

Copy **only** the allowlisted runtime files listed in `portal_deploy_allowlist` in
`decoy/image/rootfs_manifest.json` into `/opt/portal` (owned by `portal:portal`):

- **Include:** `__init__.py`, `app.py`, `db.py`, `wsgi.py`, `requirements.txt`,
  `static/`, and `templates/`.
- **Exclude (never ship inside the container):** `observables.py`, `routes.md`,
  `__pycache__/`, and any `.env` file.

Install `python3-venv`, create `/opt/portal/data` (`0750 root:portal`), install
Python dependencies into `/opt/portal/.venv`, and point `portal.service` at
Gunicorn (replacing `/usr/local/lib/portal-placeholder.py`):

```bash
apt install -y python3-venv
mkdir -p /opt/portal/data
chown root:portal /opt/portal/data
chmod 0750 /opt/portal/data
python3 -m venv /opt/portal/.venv
/opt/portal/.venv/bin/pip install --no-cache-dir -r /opt/portal/requirements.txt
```

```ini
[Unit]
Description=Vessara Operations Portal
After=network.target

[Service]
User=portal
Group=portal
WorkingDirectory=/opt/portal
ExecStart=/opt/portal/.venv/bin/gunicorn --bind 0.0.0.0:80 --workers 2 wsgi:app
AmbientCapabilities=CAP_NET_BIND_SERVICE
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Verify readiness: `curl -sf http://127.0.0.1/healthz` returns exact body `ok` (`200 text/plain`).

---

## 4. Install Baseline Filesystem Tree (`rootfs_manifest.json`)

Install every entry from `files` in `decoy/image/rootfs_manifest.json` (`decoy/image/rootfs/...`
to its `dest`), applying exact `owner:group`, `mode`, and UTC `mtime` (`touch -d <mtime>`).
When creating parent directories such as `/home/deploy/.ssh` and `/home/yadel/.ssh`,
set directory permissions to `0700` owned by that user.

---

## 5. Edge Handoff Files (Security A)

- `decoy/image/.env.template` -> `edge/templates/env.tmpl` (`{username}`, `{password}`)
- `decoy/image/robots.txt` -> `edge/templates/robots.txt`
- `decoy/app/templates/login.html` -> `edge/templates/login.html` (byte-identical)
- `decoy/app/templates/404.html` -> `edge/templates/404.html` (byte-identical)
- `decoy/app/static/style.css` & `logo.svg` -> `WEB_STATIC_DIR`
