# Rebuilding the decoy host and golden image

Host settings come from the working VM (Incus 6.0.0, Ubuntu 24.04, 18 Dec 2026).
The commands recreate those settings but have not been run on a fresh machine.

## 1. Packages

    sudo apt update
    sudo apt install -y incus zfsutils-linux git python3-venv
    sudo incus admin init --minimal
    sudo adduser "$USER" incus-admin   # then log out and back in

On Ubuntu 26.04 / kernel 7.0+, disable unprivileged AppArmor profile stacking so `systemd-networkd` inside containers can acquire DHCP leases while keeping full AppArmor confinement:

    sudo sh -c 'echo kernel.apparmor_restrict_unprivileged_unconfined=0 > /etc/sysctl.d/99-incus.conf'
    sudo sysctl -w kernel.apparmor_restrict_unprivileged_unconfined=0

## 2. Storage

    incus storage create warm-pool zfs size=20GiB

## 3. Networks

`incusbr0` is for decoys (no NAT, no routing, no DNS). `buildbr0` is only for building the image.

    incus network create incusbr0 ipv4.address=10.77.0.1/24 ipv4.nat=false \
      ipv4.routing=false ipv6.address=none dns.mode=none raw.dnsmasq=port=0
    incus network create buildbr0 ipv4.address=10.78.0.1/24 ipv4.nat=true ipv6.address=none

If `incus admin init` already made `incusbr0`, apply the same keys with `incus network set`.

## 4. ACL

    incus network acl create decoy-acl
    incus network acl rule add decoy-acl ingress action=allow source=10.77.0.1 \
      protocol=tcp destination_port=22,80,443 description="proxy to decoy" state=logged
    incus network acl rule add decoy-acl egress action=allow destination=10.77.0.1 \
      protocol=udp destination_port=67 state=enabled
    incus network set incusbr0 security.acls=decoy-acl \
      security.acls.default.ingress.action=drop security.acls.default.egress.action=drop \
      security.acls.default.ingress.logged=true security.acls.default.egress.logged=true

### 4.1 Co-located Docker isolation (persistent)

If Docker is installed on the Incus decoy host:

1. **Do not publish Docker ports on the decoy host unless explicitly allowlisted.** Any published host port (wildcard `0.0.0.0:<port>` / `:::<port>` *or* a specific non-loopback IP like `10.77.0.1:<port>` or the host LAN IP) adds a `nat PREROUTING` DNAT rule (`iifname != "docker0"`) that can intercept packets from `incusbr0` *before* Incus's `aclin.incusbr0` drop rule. Keep Docker off the decoy host or bind only explicitly allowlisted Compose services to `127.0.0.1` (`DOCKER_ALLOWED_PORTS` in `deploy/cage_test.sh`, default empty = deny all published ports).
2. **Persist a stateful `DOCKER-USER` drop rule** so unsolicited traffic from `incusbr0` can never forward into Docker bridges while preserving `ESTABLISHED,RELATED` reply packets across reboots:

```bash
sudo tee /etc/systemd/system/incus-docker-isolation.service >/dev/null <<'EOF'
[Unit]
Description=Block unsolicited incusbr0 traffic in Docker DOCKER-USER chain
After=docker.service
Wants=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'iptables -C DOCKER-USER -i incusbr0 -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN 2>/dev/null || iptables -I DOCKER-USER 1 -i incusbr0 -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN'
ExecStart=/bin/sh -c 'iptables -C DOCKER-USER -i incusbr0 -j DROP 2>/dev/null || iptables -I DOCKER-USER 2 -i incusbr0 -j DROP'

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now incus-docker-isolation.service
```

## 5. Profile

    incus profile create decoy
    incus profile set decoy limits.cpu=2 limits.memory=1GiB limits.processes=512
    incus profile device add decoy eth0 nic network=incusbr0 security.ipv4_filtering=true \
      security.mac_filtering=true security.port_isolation=true
    incus profile device add decoy root disk path=/ pool=warm-pool size=5GiB

## 6. Golden image

Start the build container:

    incus launch images:debian/12 golden-build --network buildbr0 --storage warm-pool

Provision it (`incus exec golden-build -- bash`, then run inside). These commands are reconstructed from the working image.

    apt update
    apt install -y openssh-server sudo python3 python3-venv systemd-resolved curl vim net-tools iputils-ping procps
    hostnamectl set-hostname alex-app01
    echo '127.0.1.1 alex-app01.corp.vessara.com alex-app01' >> /etc/hosts
    timedatectl set-timezone Etc/UTC

    # keep this order so the UIDs stay 1000-1007
    for u in deploy admin backup mfahmy yadel hsherif knabil alotfy; do useradd -m -s /bin/bash "$u"; done
    # Debian 12 ships a built-in backup user (/var/backups, /usr/sbin/nologin).
    # Do not pass -m to usermod: that moves root-owned /var/backups to /home/backup.
    install -d -m 0750 -o backup -g backup /home/backup
    cp -a /etc/skel/. /home/backup/
    chown -R backup:backup /home/backup
    usermod -d /home/backup -s /bin/bash backup
    getent passwd backup   # must show /home/backup and /bin/bash
    usermod -aG sudo deploy
    usermod -aG sudo admin
    passwd deploy; passwd admin; passwd backup    # values from A's gate.yaml
    passwd -l root
    for u in mfahmy yadel hsherif knabil alotfy; do passwd -l "$u"; done

    useradd -r -d /opt/portal -s /usr/sbin/nologin portal
    mkdir -p /opt/portal/data /opt/backups
    chown portal:portal /opt/portal
    chown root:portal /opt/portal/data
    chmod 0750 /opt/portal/data

Deploy the real Flask portal (per `decoy/image/README.md` and `decoy/image/rootfs_manifest.json`):

1. From the repo on the build host, copy only the 19 allowlisted files listed under `portal_deploy_allowlist.include` in `decoy/image/rootfs_manifest.json` (`decoy/app/...` -> `/opt/portal/...`), owned by `portal:portal`. Exclude `observables.py`, `routes.md`, `__pycache__/`, and any `.env` file.
2. Create the portal virtualenv inside `golden-build` and install dependencies:

       incus exec golden-build -- python3 -m venv /opt/portal/.venv
       incus exec golden-build -- /opt/portal/.venv/bin/pip install --no-cache-dir -r /opt/portal/requirements.txt

3. Seed the portal database on the build host (keep `manifest.json` outside the container for World State), then push `portal.db` (`0440 root:portal`) and `sync_status.json` (`0644 root:portal`) into `/opt/portal/data/`:

       uv run python -m decoy.image.build_seed \
         --db-path /tmp/golden-out/portal.db \
         --sync-status-path /tmp/golden-out/sync_status.json \
         --manifest-path /var/lib/vessara-world-state/manifest.json
       incus file push /tmp/golden-out/portal.db golden-build/opt/portal/data/portal.db --uid 0 --gid $(incus exec golden-build -- id -g portal) --mode 0440
       incus file push /tmp/golden-out/sync_status.json golden-build/opt/portal/data/sync_status.json --uid 0 --gid $(incus exec golden-build -- id -g portal) --mode 0644

4. Install the 16 baseline files listed under `files` in `decoy/image/rootfs_manifest.json` with their exact `owner:group`, `mode`, and UTC `mtime`, and set `0700` on created `.ssh` folders (`/home/deploy/.ssh`, `/home/yadel/.ssh`). Do not touch `authorized_keys`.
   - **Important (`incus exec` stdin bug):** when looping with `while IFS=... read ...`, always pass `</dev/null` to every `incus exec` call inside the loop (e.g. `incus exec golden-build -- chown ... </dev/null`), otherwise `incus exec` consumes the rest of the loop's stdin and exits after the first item.

5. Save the final `/etc/systemd/system/portal.service` inside `golden-build`:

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

6. Enable, start, and verify the portal inside `golden-build`:

       incus exec golden-build -- systemctl daemon-reload
       incus exec golden-build -- systemctl enable --now portal
       incus exec golden-build -- curl -sf http://127.0.0.1/healthz   # must print ok

Clean logs and caches, then publish:

    incus exec golden-build -- sh -c 'rm -f /usr/local/lib/portal-placeholder.py; rm -rf /opt/portal/__pycache__ /root/.cache; truncate -s 0 /var/log/wtmp /var/log/btmp /var/log/lastlog; rm -f /var/lib/wtmpdb/wtmp.db; journalctl --rotate; journalctl --vacuum-time=1s'
    incus stop golden-build
    incus publish golden-build --alias golden-base --reuse

## 7. Controller

See `controller/README.md`, sections 1 (virtualenv) and 2 (Incus). Check with:

    curl -s localhost:8000/health
    incus list      # two warm decoys after about a minute

For emergency teardown (skips host-side overlay diff; `--all` also clears warm pool containers):

    ./deploy/kill_decoy.sh <decoy-xxxxxxxx>
    ./deploy/kill_decoy.sh --all