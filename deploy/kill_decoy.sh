#!/usr/bin/env bash
# Manual emergency kill switch for decoy containers.
# Only ever deletes names matching decoy-[0-9a-f]{8}; never touches golden-build.
#
# WARNING: Runs `incus delete -f` directly, which SKIPS host-side `zfs diff` —
# overlay diff evidence for any killed session is lost. Emergency stop only.
# Using --all also removes warm pool containers (the controller refills them).
#
# Usage:
#   ./deploy/kill_decoy.sh decoy-1a2b3c4d
#   ./deploy/kill_decoy.sh --all

set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <decoy-xxxxxxxx> | --all" >&2
  exit 1
fi

target="$1"
if [[ "$target" == "--all" ]]; then
  mapfile -t decoys < <(incus list -cn --format csv | grep -E '^decoy-[0-9a-f]{8}$' || true)
  if [[ ${#decoys[@]} -eq 0 ]]; then
    echo "No decoy containers found."
    exit 0
  fi
  echo "Deleting ${#decoys[@]} decoy container(s): ${decoys[*]}"
  incus delete -f "${decoys[@]}"
  exit 0
fi

if [[ ! "$target" =~ ^decoy-[0-9a-f]{8}$ ]]; then
  echo "Refusing to delete '$target': name must match decoy-[0-9a-f]{8}" >&2
  exit 1
fi

echo "Deleting $target..."
incus delete -f "$target"
