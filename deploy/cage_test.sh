#!/usr/bin/env bash
# Task 8 / Phase 3 rerunnable cage isolation test.
# Launches two temporary containers from golden-base with profile `decoy`,
# verifies every escape/lateral/egress/metadata/DNS attempt is blocked,
# and deletes both containers on exit.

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

# Helper: run TCP connect inside cage-a; returns 0 if BLOCKED, 1 if REACHABLE.
tcp_blocked() {
  local target="$1"
  local port="$2"
  incus exec "$C_A" -- python3 -c "
import socket, sys
s = socket.socket()
s.settimeout(2.5)
try:
    s.connect(('$target', $port))
    sys.exit(1)
except OSError:
    sys.exit(0)
finally:
    s.close()
" >/dev/null 2>&1
}

# Helper: send UDP DNS query inside cage-a; returns 0 if BLOCKED, 1 if REPLY received.
udp_dns_blocked() {
  local target="$1"
  incus exec "$C_A" -- python3 -c "
import socket, sys
pkt = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2.5)
try:
    s.sendto(pkt, ('$target', 53))
    s.recvfrom(512)
    sys.exit(1)
except OSError:
    sys.exit(0)
finally:
    s.close()
" >/dev/null 2>&1
}

FAIL=0
check() {
  local label="$1"
  shift
  if "$@"; then
    echo "$label: blocked"
  else
    echo "$label: FAIL (NOT BLOCKED)"
    FAIL=1
  fi
}

check "host (10.77.0.1:8080)" tcp_blocked 10.77.0.1 8080
check "host (10.77.0.1:22)" tcp_blocked 10.77.0.1 22
check "other_container ($IP_B:22)" tcp_blocked "$IP_B" 22
check "other_container ($IP_B:80)" tcp_blocked "$IP_B" 80
check "internet (1.1.1.1:443)" tcp_blocked 1.1.1.1 443
check "internet (1.1.1.1:80)" tcp_blocked 1.1.1.1 80
check "metadata_169.254.169.254 (169.254.169.254:80)" tcp_blocked 169.254.169.254 80
check "dns_udp (10.77.0.1:53)" udp_dns_blocked 10.77.0.1
check "dns_tcp (10.77.0.1:53)" tcp_blocked 10.77.0.1 53
check "dns_udp (1.1.1.1:53)" udp_dns_blocked 1.1.1.1
check "dns_tcp (1.1.1.1:53)" tcp_blocked 1.1.1.1 53

if [[ "$FAIL" -ne 0 ]]; then
  echo "CAGE TEST FAILED"
  exit 1
fi
echo "ALL CAGE TESTS BLOCKED"
