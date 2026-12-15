# Local Incus Dev VM Setup (`decoy-host`)

Reference guide for Security A's local Ubuntu 24.04 KVM/libvirt VM (`decoy-host`)
provisioned on the Arch Linux host following `deploy/REBUILD.md` and
`controller/README.md`.

---

## 1. VM Overview & Host Files

| Item | Value |
| --- | --- |
| Libvirt domain | `decoy-host` (`qemu:///system`) |
| Guest OS | Ubuntu 24.04.5 LTS (kernel `6.8.0-147-generic`) |
| Resources | 4 vCPU (`host-passthrough`), 4 GiB RAM, 40 GiB qcow2 |
| Network | Libvirt `default` NAT bridge (`virbr0`), DHCP IP `192.168.122.110` |
| Guest user | `ubuntu` (passwordless `sudo`, SSH key from `~/.ssh/id_rsa.pub`) |
| Clean snapshot | `clean-incus-base` |

Host directory `/home/sonosy/virtualMachines/decoy-host/`:

- `decoy-host.qcow2` — 40 GiB VM disk image
- `noble-server-cloudimg-amd64.img` — downloaded Ubuntu 24.04 cloud image
- `user-data`, `meta-data`, `seed.iso` — cloud-init seed ISO used on first boot

*(Note: `libvirt-qemu` has ACLs `--x` on `/home/sonosy` and `/home/sonosy/virtualMachines`, `rwx` on `decoy-host/`, `rw` on `decoy-host.qcow2`, and `r` on `seed.iso`.)*

---

## 2. Arch Host Networking Note (Docker + `virbr0`)

When Docker is active on the Arch host, its `iptables` `FORWARD` policy defaults
to `DROP`, which blocks outbound NAT traffic from libvirt's `virbr0`. If
`decoy-host` loses internet access after a host reboot, re-apply these rules on
the Arch host:

```bash
sudo iptables -I DOCKER-USER -i virbr0 -j ACCEPT
sudo iptables -I DOCKER-USER -o virbr0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
```

---

## 3. Inside `decoy-host` (Incus & ZFS Layout)

| Component | Configuration |
| --- | --- |
| Incus & ZFS | `incus 6.0.0`, `zfs-2.2.2` (`ubuntu` is in `incus-admin`) |
| Storage pool | `warm-pool` (ZFS, 20 GiB loopback at `/var/lib/incus/disks/warm-pool.img`) |
| Decoy bridge | `incusbr0` (`10.77.0.1/24`, `ipv4.nat=false`, `ipv4.routing=false`, `dns.mode=none`, `raw.dnsmasq=port=0`) |
| Build bridge | `buildbr0` (`10.78.0.1/24`, `ipv4.nat=true`, used only to build `golden-base`) |
| Network ACL | `decoy-acl` attached to `incusbr0` (allows `10.77.0.1` → TCP `22,80,443` ingress and UDP `67` DHCP egress; default drop + logged) |
| Profile | `decoy` (`limits.cpu=2`, `limits.memory=1GiB`, `limits.processes=512`, `eth0` on `incusbr0` with IPv4/MAC/port isolation, `root` 5 GiB on `warm-pool`) |
| Golden image | `golden-base` (Debian 12, `sshd`, `/healthz` placeholder `portal.service`, `deploy`/`admin`/`backup` + 5 locked staff accounts, UTC) |
| Repo & venv | `/home/ubuntu/AI-Honeypot-Deception` with `.venv` (`controller/`, `edge/`, `registry/` deps) and `redis-server` (see `edge/README.md` to run live Edge + Controller tests) |
| Proxy test keypair | `/home/ubuntu/proxy_test_key` and `/home/ubuntu/proxy_test_key.pub` |

---

## 4. Day-to-Day Commands

### Manage the VM from your Arch host

```bash
# Check status and IP (if DHCP lease changes)
virsh -c qemu:///system list --all
virsh -c qemu:///system domifaddr decoy-host

# Start / graceful shutdown
virsh -c qemu:///system start decoy-host
virsh -c qemu:///system shutdown decoy-host

# Snapshot management (clean baseline: clean-incus-base)
virsh -c qemu:///system snapshot-list decoy-host
virsh -c qemu:///system snapshot-revert decoy-host clean-incus-base
```

### SSH into `decoy-host`

```bash
ssh -i ~/.ssh/id_rsa ubuntu@192.168.122.110
```

### Sync code changes from your Arch repo to `decoy-host`

```bash
tar -C /home/sonosy/Projects/AI-Honeypot-Deception \
  --exclude='.venv' --exclude='.git' --exclude='__pycache__' \
  --exclude='evidence' --exclude='*.db*' \
  --exclude='.pytest_cache' --exclude='.ruff_cache' \
  -cf - . \
| ssh -i ~/.ssh/id_rsa ubuntu@192.168.122.110 'tar -C /home/ubuntu/AI-Honeypot-Deception -xf -'
```

### Start the `BACKEND=incus` controller (inside `decoy-host`)

Use a single worker so pool refill and the 2-hour backstop thread do not
duplicate:

```bash
cd /home/ubuntu/AI-Honeypot-Deception
sudo env BACKEND=incus \
  PROXY_PUBLIC_KEY="$(cat ~/proxy_test_key.pub)" \
  EVIDENCE_DIR=/var/lib/decoy-evidence \
  MAX_SESSION_SECONDS=7200 \
  INCUS_BIN=/usr/bin/incus \
  .venv/bin/uvicorn controller.app.main:app --host 127.0.0.1 --port 8000
```

*(If running your `edge/` proxy from the Arch host against `decoy-host`, note
that `10.77.0.x` containers are only reachable from `10.77.0.1` inside
`decoy-host` because `incusbr0` has `ipv4.routing=false` and `decoy-acl`.
Run `edge/` inside `decoy-host` or tunnel `8000` + jump SSH through `ubuntu@192.168.122.110`.)*

### Smoke-test `allocate`, SSH, `/healthz`, and `destroy` (inside `decoy-host`)

```bash
# 1. Health check (also starts the 2-container warm pool refill)
curl -s http://127.0.0.1:8000/health
sudo incus list

# 2. Allocate a container
curl -s -XPOST http://127.0.0.1:8000/allocate \
  -H 'content-type: application/json' \
  -d '{"identity_id":"id-incus-test"}'

# 3. Verify second-hop SSH and /healthz (replace <DECOY_IP> with returned ip)
ssh -i ~/proxy_test_key deploy@<DECOY_IP> 'hostname && whoami && touch /tmp/incus-proof.txt'
curl -sf http://<DECOY_IP>/healthz

# 4. Destroy and verify diff evidence (replace <CID> with returned container_id)
curl -s -XDELETE http://127.0.0.1:8000/containers/<CID>
sudo grep 'incus-proof.txt' /var/lib/decoy-evidence/<CID>.diff.json
```

### Sync `golden-base` updates from B

When B updates the golden image on their VM, export on B and import on
`decoy-host`:

```bash
# On B's VM:
incus image export golden-base golden-base

# On decoy-host:
sudo incus image import golden-base.tar.gz --alias golden-base --reuse
```
