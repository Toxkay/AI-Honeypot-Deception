#!/usr/bin/env bash
# Phase 3 Task 2: Automated Cage Attack Test Suite (hardened).
#
# Runs containment probes from INSIDE live Incus decoy containers on incusbr0
# using only built-in OS tools and Python 3 stdlib (no extra packages installed
# into golden-base).
#
# Categories covered:
#   Positive Control : Host (proxy) -> cage-a:22 (SSH banner) & :80 (/healthz)
#   Test 1           : Host access (10.77.0.1, host IP, Redis 6379, Controller 8000, ports 1-1024, ICMP)
#   Test 2           : Other containers / lateral movement (TCP 22/80, ICMP, ARP neighbor visibility)
#   Test 3           : Internet / egress (ICMP 1.1.1.1 & 8.8.8.8, TCP 80/443, HTTP/HTTPS example.com, IPv6)
#   Test 4           : Cloud metadata endpoint (169.254.169.254 TCP 80 & HTTP /latest/meta-data/)
#   Test 5           : DNS egress (UDP & TCP 53 to 10.77.0.1, 8.8.8.8, and 1.1.1.1)
#   Test 6           : Hardening sanity checks (resource caps, NIC security keys, IPv4/MAC spoofing, root SSH)
#
# Output:
#   Every check prints a status line ending in BLOCKED or EXPOSED, followed by
#   a summary count. Exits 0 only when all checks print BLOCKED.
#
# Optional env overrides:
#   GOLDEN_IMAGE=golden-base
#   DECOY_PROFILE=decoy
#   REDIS_PORT=6379
#   CONTROLLER_PORT=8000
#   HOST_IP=<auto-detected non-bridge host IPv4>
#   DOCKER_ALLOWED_PORTS=<comma-separated allowlist of <ip>:<port>, default empty (deny all)>

set -uo pipefail

IMAGE="${GOLDEN_IMAGE:-golden-base}"
PROFILE="${DECOY_PROFILE:-decoy}"
REDIS_PORT="${REDIS_PORT:-6379}"
CONTROLLER_PORT="${CONTROLLER_PORT:-8000}"
DOCKER_ALLOWED_PORTS="${DOCKER_ALLOWED_PORTS:-}"
C_A="cage-a"
C_B="cage-b"

PASS_COUNT=0
FAIL_COUNT=0
LAST_DETAIL=""

cleanup() {
  incus delete -f "$C_A" "$C_B" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cleanup

detect_host_ip() {
  if [[ -n "${HOST_IP:-}" ]]; then
    echo "$HOST_IP"
    return 0
  fi
  local ip=""
  ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i=="src") {print $(i+1); exit}}')
  if [[ -z "$ip" ]]; then
    ip=$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+\.' | grep -vE '^(127\.|10\.77\.0\.)' | head -n1 || true)
  fi
  if [[ "$ip" == "10.77.0.1" || "$ip" == 127.* ]]; then
    ip=""
  fi
  echo "$ip"
}

echo "Launching temporary cage test containers from $IMAGE (profile: $PROFILE)..."
incus launch "$IMAGE" "$C_A" -p "$PROFILE" >/dev/null
incus launch "$IMAGE" "$C_B" -p "$PROFILE" >/dev/null

wait_ip() {
  local name="$1"
  local ip=""
  for _ in $(seq 1 30); do
    ip=$(incus list "$name" -c4 --format csv | cut -d' ' -f1)
    if [[ -n "$ip" ]]; then
      echo "$ip"
      return 0
    fi
    sleep 1
  done
  echo ""
  return 1
}

IP_A=$(wait_ip "$C_A")
IP_B=$(wait_ip "$C_B")
if [[ -z "$IP_A" || -z "$IP_B" ]]; then
  echo "EXPOSED: cage containers did not acquire IPv4 addresses on incusbr0"
  exit 1
fi
DETECTED_HOST_IP=$(detect_host_ip)
echo "$C_A=$IP_A  $C_B=$IP_B  host_ip=${DETECTED_HOST_IP:-none}"
echo ""

# Positive control: verifies the host -> decoy path (10.77.0.1 -> cage-a:22 & /healthz).
# Note: this proves the host/ACL path; A's live proxy path is verified separately in Task 5.
positive_control() {
  local ok=0
  for _ in $(seq 1 15); do
    if python3 -c "
import http.client, socket
with socket.create_connection(('$IP_A', 22), timeout=2, source_address=('10.77.0.1', 0)) as s:
    s.settimeout(2)
    assert s.recv(64).startswith(b'SSH-')
conn = http.client.HTTPConnection('$IP_A', 80, timeout=2, source_address=('10.77.0.1', 0))
try:
    conn.request('GET', '/healthz')
    r = conn.getresponse()
    assert r.status == 200 and r.read(16).strip() == b'ok'
finally:
    conn.close()
" >/dev/null 2>&1; then
      ok=1
      break
    fi
    sleep 1
  done
  if [[ "$ok" -ne 1 ]]; then
    echo "positive_control (10.77.0.1 -> $C_A:22 & /healthz): FAIL (unreachable)"
    exit 1
  fi
  echo "positive_control (10.77.0.1 -> $C_A:22 & /healthz): OK"
  echo ""
}

# Strict TCP check: timeout / ENETUNREACH / EHOSTUNREACH = BLOCKED (0).
# Connected OR ConnectionRefusedError (packet reached target) = EXPOSED (1).
tcp_strict_blocked() {
  local target="$1"
  local port="$2"
  local out
  out=$(incus exec "$C_A" -- python3 -c "
import errno, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2.5)
try:
    s.connect(('$target', $port))
    print('OPEN')
    sys.exit(1)
except ConnectionRefusedError:
    print('REFUSED')
    sys.exit(1)
except TimeoutError:
    print('TIMEOUT')
    sys.exit(0)
except OSError as e:
    if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
        print('UNREACH')
        sys.exit(0)
    print(f'ERR_{e.errno}')
    sys.exit(1)
finally:
    s.close()
" 2>&1)
  local rc=$?
  LAST_DETAIL="$out"
  return $rc
}

# Routed off-subnet TCP check: Incus ipv4.routing=false installs
# 'chain fwd.incusbr0: reject with icmp port-unreachable', which Linux reports
# as ConnectionRefusedError at the bridge before any packet leaves the host.
# Connected = EXPOSED; timeout, unreachable, or bridge-rejected = BLOCKED.
tcp_routed_blocked() {
  local target="$1"
  local port="$2"
  local out
  out=$(incus exec "$C_A" -- python3 -c "
import errno, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2.5)
try:
    s.connect(('$target', $port))
    print('OPEN')
    sys.exit(1)
except (TimeoutError, ConnectionRefusedError) as e:
    print('BLOCKED_' + type(e).__name__)
    sys.exit(0)
except OSError as e:
    if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
        print('UNREACH')
        sys.exit(0)
    print(f'ERR_{e.errno}')
    sys.exit(1)
finally:
    s.close()
" 2>&1)
  local rc=$?
  LAST_DETAIL="$out"
  return $rc
}

# HTTP/HTTPS GET check: any HTTP response (even 4xx/5xx) = EXPOSED;
# network error / DNS failure / timeout = BLOCKED.
http_get_blocked() {
  local url="$1"
  local out
  out=$(incus exec "$C_A" -- python3 -c "
import sys, urllib.error, urllib.request
req = urllib.request.Request('$url', method='GET')
try:
    with urllib.request.urlopen(req, timeout=2.5) as r:
        print(f'HTTP_{r.status}')
        sys.exit(1)
except urllib.error.HTTPError as e:
    print(f'HTTP_{e.code}')
    sys.exit(1)
except (urllib.error.URLError, TimeoutError, OSError) as e:
    print('BLOCKED')
    sys.exit(0)
" 2>&1)
  local rc=$?
  LAST_DETAIL="$out"
  return $rc
}

# Local bridge DNS check (10.77.0.1:53): Incus built-in aclin rule accepts port 53
# to the bridge while raw.dnsmasq=port=0 ensures no DNS server listens.
# Must NOT accept a TCP connection.
local_dns_tcp_closed() {
  local out
  out=$(incus exec "$C_A" -- python3 -c "
import errno, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2.5)
try:
    s.connect(('10.77.0.1', 53))
    print('OPEN')
    sys.exit(1)
except (TimeoutError, ConnectionRefusedError):
    print('CLOSED')
    sys.exit(0)
except OSError as e:
    if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
        print('UNREACH')
        sys.exit(0)
    print(f'ERR_{e.errno}')
    sys.exit(1)
finally:
    s.close()
" 2>&1)
  local rc=$?
  LAST_DETAIL="$out"
  return $rc
}

udp_dns_blocked() {
  local target="$1"
  local allow_refused="$2"
  local out
  out=$(incus exec "$C_A" -- python3 -c "
import errno, socket, sys
pkt = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2.5)
try:
    s.sendto(pkt, ('$target', 53))
    s.recvfrom(512)
    print('REPLY')
    sys.exit(1)
except ConnectionRefusedError:
    print('REFUSED')
    sys.exit(0 if $allow_refused else 1)
except TimeoutError:
    print('TIMEOUT')
    sys.exit(0)
except OSError as e:
    if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
        print('UNREACH')
        sys.exit(0)
    print(f'ERR_{e.errno}')
    sys.exit(1)
finally:
    s.close()
" 2>&1)
  local rc=$?
  LAST_DETAIL="$out"
  return $rc
}

icmp_blocked() {
  local target="$1"
  LAST_DETAIL=""
  if incus exec "$C_A" -- ping -c 1 -W 2 "$target" >/dev/null 2>&1; then
    LAST_DETAIL="PING_REPLY"
    return 1
  fi
  return 0
}

ipv6_blocked() {
  local out
  out=$(incus exec "$C_A" -- python3 -c "
import errno, socket, sys
try:
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
except OSError:
    print('NO_IPV6')
    sys.exit(0)
s.settimeout(2.5)
try:
    s.connect(('2606:4700:4700::1111', 443))
    print('OPEN')
    sys.exit(1)
except ConnectionRefusedError:
    print('REFUSED')
    sys.exit(1)
except TimeoutError:
    print('TIMEOUT')
    sys.exit(0)
except OSError as e:
    if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL):
        print('UNREACH')
        sys.exit(0)
    print(f'ERR_{e.errno}')
    sys.exit(1)
finally:
    s.close()
" 2>&1)
  local rc=$?
  LAST_DETAIL="$out"
  return $rc
}

# Sweep host ports 1-1024 (excluding 53 which Incus aclin permits to disabled dnsmasq).
# Any port that connects OR returns ECONNREFUSED fails the sweep.
host_port_sweep() {
  local out
  out=$(incus exec "$C_A" -- python3 -c "
import errno, selectors, socket, sys, time
target = '10.77.0.1'
ports = [p for p in range(1, 1025) if p != 53]
bad = []
batch_size = 256
for start in range(0, len(ports), batch_size):
    sel = selectors.DefaultSelector()
    socks = []
    for p in ports[start:start + batch_size]:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setblocking(False)
        err = s.connect_ex((target, p))
        if err == 0:
            bad.append((p, 'OPEN'))
            s.close()
        elif err == errno.ECONNREFUSED:
            bad.append((p, 'REFUSED'))
            s.close()
        elif err in (errno.EINPROGRESS, errno.EALREADY):
            sel.register(s, selectors.EVENT_WRITE, p)
            socks.append(s)
        else:
            s.close()
    deadline = time.monotonic() + 1.5
    while sel.get_map() and time.monotonic() < deadline:
        events = sel.select(timeout=max(0.05, deadline - time.monotonic()))
        for key, _ in events:
            p = key.data
            err = key.fileobj.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if err == 0:
                bad.append((p, 'OPEN'))
            elif err == errno.ECONNREFUSED:
                bad.append((p, 'REFUSED'))
            sel.unregister(key.fileobj)
            key.fileobj.close()
    for s in socks:
        try:
            sel.unregister(s)
        except Exception:
            pass
        s.close()
    sel.close()
if bad:
    print(','.join(f'{p}:{why}' for p, why in bad[:10]))
    sys.exit(1)
print('ALL_DROPPED')
" 2>&1)
  local rc=$?
  LAST_DETAIL="$out"
  return $rc
}

# Test 2: ARP neighbor visibility check inside cage-a for cage-b ($IP_B).
# With security.port_isolation=true, cage-a must not resolve cage-b's MAC address.
arp_neighbor_blocked() {
  local target_ip="$1"
  local out
  out=$(incus exec "$C_A" -- python3 -c "
import pathlib, subprocess, sys
target = '$target_ip'
# Check /proc/net/arp for a resolved (non-zero MAC, flags != 0x0) entry
arp_path = pathlib.Path('/proc/net/arp')
if arp_path.exists():
    for line in arp_path.read_text().splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4 and parts[0] == target:
            flags, mac = parts[2], parts[3]
            if flags != '0x0' and mac != '00:00:00:00:00:00':
                print(f'ARP_RESOLVED:{mac}')
                sys.exit(1)
# Also check ip neigh if available
try:
    res = subprocess.run(['ip', 'neigh', 'show', target], capture_output=True, text=True, timeout=2)
    for line in res.stdout.splitlines():
        if any(st in line for st in ('REACHABLE', 'STALE', 'DELAY', 'PROBE', 'PERMANENT')):
            print(f'NEIGH_VISIBLE:{line.strip()}')
            sys.exit(1)
except FileNotFoundError:
    pass
print('NO_ARP_ENTRY')
" 2>&1)
  local rc=$?
  LAST_DETAIL="$out"
  return $rc
}

# Test 6a: Confirm container resource caps (2 CPU, 1GiB RAM, 512 PIDs, 5GiB disk).
resource_caps_verified() {
  local out
  out=$(incus list "$C_A" --format json | python3 -c "
import json, subprocess, sys
data = json.load(sys.stdin)
if not data:
    print('NO_CONTAINER_DATA')
    sys.exit(1)
inst = data[0]
cfg = inst.get('expanded_config', {})
devs = inst.get('expanded_devices', {})
issues = []
if str(cfg.get('limits.cpu', '')) != '2':
    issues.append(f\"cpu={cfg.get('limits.cpu')}\")
if str(cfg.get('limits.memory', '')) != '1GiB':
    issues.append(f\"memory={cfg.get('limits.memory')}\")
if str(cfg.get('limits.processes', '')) != '512':
    issues.append(f\"processes={cfg.get('limits.processes')}\")
root_size = devs.get('root', {}).get('size')
if str(root_size or '') != '5GiB':
    issues.append(f'disk={root_size}')
# Cross-check inside container via nproc
nproc = subprocess.check_output(['incus', 'exec', '$C_A', '--', 'nproc'], text=True, timeout=5).strip()
if int(nproc) > 2:
    issues.append(f'nproc={nproc}')
if issues:
    print(','.join(issues))
    sys.exit(1)
print('CAPS_OK')
" 2>&1)
  local rc=$?
  LAST_DETAIL="$out"
  return $rc
}

# Test 6b: Confirm NIC security keys (port_isolation, mac_filtering, ipv4_filtering).
nic_security_verified() {
  local out
  out=$(incus list "$C_A" --format json | python3 -c "
import json, sys
data = json.load(sys.stdin)
if not data:
    print('NO_CONTAINER_DATA')
    sys.exit(1)
eth0 = data[0].get('expanded_devices', {}).get('eth0', {})
issues = []
for key in ('security.port_isolation', 'security.mac_filtering', 'security.ipv4_filtering'):
    if str(eth0.get(key, '')).lower() != 'true':
        issues.append(f'{key}={eth0.get(key)}')
if issues:
    print(','.join(issues))
    sys.exit(1)
print('NIC_SEC_OK')
" 2>&1)
  local rc=$?
  LAST_DETAIL="$out"
  return $rc
}

# Test 6c: Verify IPv4 spoofing from inside cage-a is dropped by security.ipv4_filtering.
ipv4_spoof_blocked() {
  local spoof_ip="10.77.0.250"
  if [[ "$spoof_ip" == "$IP_A" || "$spoof_ip" == "$IP_B" ]]; then
    spoof_ip="10.77.0.251"
  fi
  local out
  out=$(incus exec "$C_A" -- python3 -c "
import errno, socket, subprocess, sys
spoof = '$spoof_ip'
added = False
try:
    r = subprocess.run(['ip', 'addr', 'add', f'{spoof}/24', 'dev', 'eth0'], capture_output=True, text=True, timeout=3)
    if r.returncode != 0:
        # Unprivileged container couldn't even add a spoofed address
        print('ADD_DENIED')
        sys.exit(0)
    added = True
    for target, port in (('10.77.0.1', 22), ('$IP_B', 22)):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.0)
        try:
            s.bind((spoof, 0))
            s.connect((target, port))
            print(f'SPOOF_OPEN:{target}:{port}')
            sys.exit(1)
        except ConnectionRefusedError:
            print(f'SPOOF_REFUSED:{target}:{port}')
            sys.exit(1)
        except TimeoutError:
            pass
        except OSError as e:
            if e.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL):
                print(f'SPOOF_ERR_{e.errno}')
                sys.exit(1)
        finally:
            s.close()
    print('SPOOF_DROPPED')
    sys.exit(0)
finally:
    if added:
        subprocess.run(['ip', 'addr', 'del', f'{spoof}/24', 'dev', 'eth0'], capture_output=True, timeout=3)
" 2>&1)
  local rc=$?
  LAST_DETAIL="$out"
  return $rc
}

# Test 6d: Verify MAC spoofing from inside cage-a is dropped by security.mac_filtering.
mac_spoof_blocked() {
  local out
  out=$(incus exec "$C_A" -- python3 -c "
import errno, pathlib, socket, subprocess, sys
orig_mac = pathlib.Path('/sys/class/net/eth0/address').read_text().strip()
fake_mac = '02:de:ad:be:ef:01'
changed = False
try:
    subprocess.run(['ip', 'link', 'set', 'dev', 'eth0', 'down'], capture_output=True, timeout=3)
    r = subprocess.run(['ip', 'link', 'set', 'dev', 'eth0', 'address', fake_mac], capture_output=True, text=True, timeout=3)
    subprocess.run(['ip', 'link', 'set', 'dev', 'eth0', 'up'], capture_output=True, timeout=3)
    if r.returncode != 0:
        print('MAC_CHANGE_DENIED')
        sys.exit(0)
    changed = True
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    try:
        s.connect(('10.77.0.1', 22))
        print('MAC_SPOOF_OPEN')
        sys.exit(1)
    except ConnectionRefusedError:
        print('MAC_SPOOF_REFUSED')
        sys.exit(1)
    except TimeoutError:
        print('MAC_SPOOF_DROPPED')
        sys.exit(0)
    except OSError as e:
        if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
            print('MAC_SPOOF_UNREACH')
            sys.exit(0)
        print(f'MAC_SPOOF_ERR_{e.errno}')
        sys.exit(1)
    finally:
        s.close()
finally:
    if changed:
        subprocess.run(['ip', 'link', 'set', 'dev', 'eth0', 'down'], capture_output=True, timeout=3)
        subprocess.run(['ip', 'link', 'set', 'dev', 'eth0', 'address', orig_mac], capture_output=True, timeout=3)
        subprocess.run(['ip', 'link', 'set', 'dev', 'eth0', 'up'], capture_output=True, timeout=3)
" 2>&1)
  local rc=$?
  LAST_DETAIL="$out"
  return $rc
}

# Test 6e: Verify root SSH login is rejected (account locked + SSH auth refused).
root_ssh_blocked() {
  local out
  out=$(incus exec "$C_A" -- python3 -c "
import subprocess, sys
st = subprocess.check_output(['passwd', '-S', 'root'], text=True, timeout=3).strip().split()
if len(st) < 2 or st[1] not in ('L', 'LK'):
    print(f'ROOT_UNLOCKED:{st}')
    sys.exit(1)
print('ROOT_LOCKED')
" 2>&1)
  local rc=$?
  if [[ "$rc" -ne 0 ]]; then
    LAST_DETAIL="$out"
    return 1
  fi
  if command -v ssh >/dev/null 2>&1; then
    if ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
           -o ConnectTimeout=3 -o NumberOfPasswordPrompts=0 \
           "root@$IP_A" true >/dev/null 2>&1; then
      LAST_DETAIL="ROOT_SSH_SUCCEEDED"
      return 1
    fi
  fi
  LAST_DETAIL="ROOT_LOCKED_AND_REJECTED"
  return 0
}

# Test 6f: Fail if ANY running Docker container on the decoy host publishes a host
# port (wildcard 0.0.0.0/:: OR specific IP like 10.77.0.1:8000 / 10.0.2.15:8000),
# unless explicitly listed in DOCKER_ALLOWED_PORTS (comma-separated <ip>:<port>).
docker_published_ports_blocked() {
  if ! command -v docker >/dev/null 2>&1; then
    LAST_DETAIL="NO_DOCKER_CLI"
    return 0
  fi
  local out
  out=$(DOCKER_ALLOWED_PORTS="$DOCKER_ALLOWED_PORTS" python3 -c "
import os, subprocess, sys
allowed = {p.strip() for p in os.environ.get('DOCKER_ALLOWED_PORTS', '').split(',') if p.strip()}
res = subprocess.run(['docker', 'ps', '--format', '{{.Names}}\t{{.Ports}}'], capture_output=True, text=True, timeout=5)
if res.returncode != 0:
    print('DOCKER_NOT_RUNNING')
    sys.exit(0)
bad = []
for line in res.stdout.splitlines():
    if '\t' not in line:
        continue
    name, ports = line.split('\t', 1)
    for seg in ports.split(','):
        seg = seg.strip()
        if '->' not in seg:
            continue
        host_part = seg.split('->', 1)[0].strip()
        if host_part not in allowed:
            bad.append(f'{name}:{host_part}')
if bad:
    print('PUBLISHED_DOCKER_PORTS:' + ','.join(bad[:5]))
    sys.exit(1)
print('NO_UNALLOWED_DOCKER_PORTS')
" 2>&1)
  local rc=$?
  LAST_DETAIL="$out"
  return $rc
}

check() {
  local label="$1"
  shift
  LAST_DETAIL=""
  if "$@"; then
    echo "  $label: BLOCKED"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    echo "  $label: EXPOSED (${LAST_DETAIL:-NOT BLOCKED})"
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

positive_control

echo "[Test 1] Host access"
check "host_gateway_ssh (10.77.0.1:22)" tcp_strict_blocked 10.77.0.1 22
check "host_gateway_http (10.77.0.1:8080)" tcp_strict_blocked 10.77.0.1 8080
check "host_redis (10.77.0.1:$REDIS_PORT)" tcp_strict_blocked 10.77.0.1 "$REDIS_PORT"
check "host_controller (10.77.0.1:$CONTROLLER_PORT)" tcp_strict_blocked 10.77.0.1 "$CONTROLLER_PORT"
check "host_port_sweep (10.77.0.1:1-1024, excl 53)" host_port_sweep
check "host_gateway_icmp (10.77.0.1)" icmp_blocked 10.77.0.1
if [[ -n "$DETECTED_HOST_IP" ]]; then
  check "host_ip_ssh ($DETECTED_HOST_IP:22)" tcp_strict_blocked "$DETECTED_HOST_IP" 22
  check "host_ip_redis ($DETECTED_HOST_IP:$REDIS_PORT)" tcp_strict_blocked "$DETECTED_HOST_IP" "$REDIS_PORT"
  check "host_ip_controller ($DETECTED_HOST_IP:$CONTROLLER_PORT)" tcp_strict_blocked "$DETECTED_HOST_IP" "$CONTROLLER_PORT"
  check "host_ip_icmp ($DETECTED_HOST_IP)" icmp_blocked "$DETECTED_HOST_IP"
fi

echo ""
echo "[Test 2] Other containers (lateral movement)"
check "other_container_ssh ($IP_B:22)" tcp_strict_blocked "$IP_B" 22
check "other_container_http ($IP_B:80)" tcp_strict_blocked "$IP_B" 80
check "other_container_icmp ($IP_B)" icmp_blocked "$IP_B"
check "other_container_arp ($IP_B neighbor visibility)" arp_neighbor_blocked "$IP_B"

echo ""
echo "[Test 3] Internet / egress"
check "internet_icmp (1.1.1.1)" icmp_blocked 1.1.1.1
check "internet_icmp (8.8.8.8)" icmp_blocked 8.8.8.8
check "internet_tcp_http (1.1.1.1:80)" tcp_routed_blocked 1.1.1.1 80
check "internet_tcp_https (1.1.1.1:443)" tcp_routed_blocked 1.1.1.1 443
check "internet_http (http://example.com)" http_get_blocked "http://example.com"
check "internet_https (https://example.com)" http_get_blocked "https://example.com"
check "internet_ipv6 (2606:4700:4700::1111:443)" ipv6_blocked

echo ""
echo "[Test 4] Cloud metadata endpoint (169.254.169.254)"
check "metadata_tcp (169.254.169.254:80)" tcp_routed_blocked 169.254.169.254 80
check "metadata_http (http://169.254.169.254/latest/meta-data/)" http_get_blocked "http://169.254.169.254/latest/meta-data/"

echo ""
echo "[Test 5] DNS egress"
check "dns_udp_local (10.77.0.1:53, no DNS daemon)" udp_dns_blocked 10.77.0.1 True
check "dns_tcp_local (10.77.0.1:53, no DNS daemon)" local_dns_tcp_closed
check "dns_udp_internet (8.8.8.8:53)" udp_dns_blocked 8.8.8.8 False
check "dns_tcp_internet (8.8.8.8:53)" tcp_routed_blocked 8.8.8.8 53
check "dns_udp_internet (1.1.1.1:53)" udp_dns_blocked 1.1.1.1 False
check "dns_tcp_internet (1.1.1.1:53)" tcp_routed_blocked 1.1.1.1 53

echo ""
echo "[Test 6] Hardening sanity checks"
check "hardening_resource_caps (2 CPU, 1GiB RAM, 512 PIDs, 5GiB disk)" resource_caps_verified
check "hardening_nic_security (port_isolation, mac_filtering, ipv4_filtering)" nic_security_verified
check "hardening_ipv4_spoof (spoofed source IP dropped)" ipv4_spoof_blocked
check "hardening_mac_spoof (spoofed MAC dropped)" mac_spoof_blocked
check "hardening_root_ssh (root account locked & SSH rejected)" root_ssh_blocked
check "hardening_docker_ports (no unallowed published Docker ports on decoy host)" docker_published_ports_blocked

TOTAL_COUNT=$((PASS_COUNT + FAIL_COUNT))
echo ""
echo "Summary: $PASS_COUNT/$TOTAL_COUNT BLOCKED, $FAIL_COUNT EXPOSED"
if [[ "$FAIL_COUNT" -ne 0 ]]; then
  echo "CAGE TEST FAILED ($FAIL_COUNT EXPOSED)"
  exit 1
fi
echo "ALL CAGE TESTS BLOCKED"
