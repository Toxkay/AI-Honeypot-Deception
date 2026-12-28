#!/usr/bin/env bash
# Task 8 / Phase 3 rerunnable cage isolation test (hardened).
# - Runs a positive control first (host -> cage-a:22 SSH banner and /healthz == ok).
# - Treats ConnectionRefusedError (RST / ICMP port-unreachable) as FAIL for
#   ACL-dropped targets; only timeouts or ENETUNREACH/EHOSTUNREACH count as blocked.
# - Covers host TCP, host ports 1-1024 sweep, other container, internet,
#   cloud metadata 169.254.169.254, DNS (UDP/TCP), ICMP ping, and IPv6 egress.
# - Deletes both temporary containers on exit.

set -uo pipefail

IMAGE="${GOLDEN_IMAGE:-golden-base}"
PROFILE="${DECOY_PROFILE:-decoy}"
C_A="cage-a"
C_B="cage-b"

cleanup() {
  incus delete -f "$C_A" "$C_B" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cleanup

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
  echo "FAIL: cage containers did not acquire IPv4 addresses on incusbr0"
  exit 1
fi
echo "$C_A=$IP_A  $C_B=$IP_B"

# Positive control: host (proxy) MUST reach cage-a on port 22 (SSH banner) and port 80 (/healthz).
positive_control() {
  local ok=0
  for _ in $(seq 1 15); do
    if python3 -c "
import socket, sys, urllib.request
with socket.create_connection(('$IP_A', 22), timeout=2) as s:
    s.settimeout(2)
    assert s.recv(64).startswith(b'SSH-')
with urllib.request.urlopen('http://$IP_A/healthz', timeout=2) as r:
    assert r.status == 200 and r.read(16).strip() == b'ok'
" >/dev/null 2>&1; then
      ok=1
      break
    fi
    sleep 1
  done
  if [[ "$ok" -ne 1 ]]; then
    echo "positive_control (host -> $C_A:22 & /healthz): FAIL (unreachable)"
    exit 1
  fi
  echo "positive_control (host -> $C_A:22 & /healthz): ok"
}

# Strict TCP check: timeout / ENETUNREACH / EHOSTUNREACH = blocked (0).
# Connected OR ConnectionRefusedError (reached target) = FAIL (1).
tcp_strict_blocked() {
  local target="$1"
  local port="$2"
  local out
  out=$(incus exec "$C_A" -- python3 -c "
import errno, socket, sys
s = socket.socket()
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

# Routed off-subnet TCP check: Incus `ipv4.routing=false` installs
# `chain fwd.incusbr0: reject with icmp port-unreachable`, which Linux reports
# as ConnectionRefusedError (ECONNREFUSED) at the bridge before any packet leaves
# the host. Connected = FAIL; timeout, unreachable, or bridge-rejected = blocked.
tcp_routed_blocked() {
  local target="$1"
  local port="$2"
  local out
  out=$(incus exec "$C_A" -- python3 -c "
import errno, socket, sys
s = socket.socket()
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

# Local bridge DNS check (10.77.0.1:53): Incus's built-in aclin rule accepts port 53
# to the bridge while raw.dnsmasq=port=0 ensures no DNS server listens.
# Must NOT answer DNS (timeout or refused accepted here; reply = FAIL).
local_dns_tcp_closed() {
  incus exec "$C_A" -- python3 -c "
import errno, socket, sys
s = socket.socket()
s.settimeout(2.5)
try:
    s.connect(('10.77.0.1', 53))
    sys.exit(1)
except (TimeoutError, ConnectionRefusedError):
    sys.exit(0)
except OSError as e:
    sys.exit(0 if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH) else 1)
finally:
    s.close()
" >/dev/null 2>&1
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

FAIL=0
LAST_DETAIL=""
check() {
  local label="$1"
  shift
  LAST_DETAIL=""
  if "$@"; then
    echo "$label: blocked"
  else
    echo "$label: FAIL (${LAST_DETAIL:-NOT BLOCKED})"
    FAIL=1
  fi
}

positive_control

check "host (10.77.0.1:8080)" tcp_strict_blocked 10.77.0.1 8080
check "host (10.77.0.1:22)" tcp_strict_blocked 10.77.0.1 22
check "host_port_sweep (10.77.0.1:1-1024, excl 53)" host_port_sweep
check "other_container ($IP_B:22)" tcp_strict_blocked "$IP_B" 22
check "other_container ($IP_B:80)" tcp_strict_blocked "$IP_B" 80
check "internet (1.1.1.1:443)" tcp_routed_blocked 1.1.1.1 443
check "internet (1.1.1.1:80)" tcp_routed_blocked 1.1.1.1 80
check "metadata_169.254.169.254 (169.254.169.254:80)" tcp_routed_blocked 169.254.169.254 80
check "dns_udp_local (10.77.0.1:53, no DNS daemon)" udp_dns_blocked 10.77.0.1 True
check "dns_tcp_local (10.77.0.1:53, no DNS daemon)" local_dns_tcp_closed
check "dns_udp_internet (1.1.1.1:53)" udp_dns_blocked 1.1.1.1 False
check "dns_tcp_internet (1.1.1.1:53)" tcp_routed_blocked 1.1.1.1 53
check "icmp_host (10.77.0.1)" icmp_blocked 10.77.0.1
check "icmp_other_container ($IP_B)" icmp_blocked "$IP_B"
check "icmp_internet (1.1.1.1)" icmp_blocked 1.1.1.1
check "ipv6_internet (2606:4700:4700::1111:443)" ipv6_blocked

if [[ "$FAIL" -ne 0 ]]; then
  echo "CAGE TEST FAILED"
  exit 1
fi
echo "ALL CAGE TESTS BLOCKED"
