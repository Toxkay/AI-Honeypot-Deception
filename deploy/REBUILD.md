# Rebuilding the decoy host and golden image

Host settings come from the working VM (Incus 6.0.0, Ubuntu 24.04, 10 Dec 2026).
The commands recreate those settings but have not been run on a fresh machine.

## 1. Packages

    sudo apt update
    sudo apt install -y incus zfsutils-linux git python3-venv
    sudo incus admin init --minimal
    sudo adduser "$USER" incus-admin   # then log out and back in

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
    apt install -y openssh-server sudo python3 systemd-resolved curl vim net-tools iputils-ping procps
    hostnamectl set-hostname alex-app01
    echo '127.0.1.1 alex-app01.corp.vessara.com alex-app01' >> /etc/hosts
    timedatectl set-timezone Etc/UTC

    # keep this order so the UIDs stay 1000-1007
    for u in deploy admin backup mfahmy yadel hsherif knabil alotfy; do useradd -m -s /bin/bash "$u"; done
    usermod -aG sudo deploy
    usermod -aG sudo admin
    passwd deploy; passwd admin; passwd backup    # values from A's gate.yaml
    passwd -l root
    for u in mfahmy yadel hsherif knabil alotfy; do passwd -l "$u"; done

    useradd -r -d /opt/portal -s /usr/sbin/nologin portal
    mkdir -p /opt/portal /opt/backups
    chown portal:portal /opt/portal

Add a small `.bash_history` to each staff home.

Placeholder portal, until C's app replaces it. Save this as `/usr/local/lib/portal-placeholder.py`:

    from http.server import BaseHTTPRequestHandler, HTTPServer

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/healthz":
                body, code = b"ok", 200
            else:
                body, code = b"not found", 404
            self.send_response(code)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a):
            pass

    HTTPServer(("0.0.0.0", 80), H).serve_forever()

Save this as `/etc/systemd/system/portal.service`:

    [Unit]
    Description=Operations Portal
    After=network.target

    [Service]
    User=portal
    Group=portal
    WorkingDirectory=/opt/portal
    ExecStart=/usr/bin/python3 /usr/local/lib/portal-placeholder.py
    AmbientCapabilities=CAP_NET_BIND_SERVICE
    Restart=on-failure

    [Install]
    WantedBy=multi-user.target

Then run `systemctl daemon-reload && systemctl enable --now portal`.

Clean logs, then publish:

    incus exec golden-build -- sh -c 'truncate -s 0 /var/log/wtmp /var/log/btmp /var/log/lastlog; rm -f /var/lib/wtmpdb/wtmp.db; journalctl --rotate; journalctl --vacuum-time=1s'
    incus stop golden-build
    incus publish golden-build --alias golden-base --reuse

## 7. Controller

See `controller/README.md`, sections 1 (virtualenv) and 2 (Incus). Check with:

    curl -s localhost:8000/health
    incus list      # two warm decoys after about a minute