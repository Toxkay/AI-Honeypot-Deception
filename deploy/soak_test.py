"""Task 7 warm pool soak test against a live Incus controller.

Runs single and concurrent allocate/destroy cycles (including verifying the
max-container cap returns 503 pool_empty) and checks Incus afterwards for leaked
allocated, creating, or destroying containers.

Example (on Incus-Test):
    python3 deploy/soak_test.py --url http://127.0.0.1:8080 --cycles 20
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

DECOY_RE = re.compile(r"^decoy-[0-9a-f]{8}$")


def _req(
    base_url: str, method: str, path: str, body: dict | None = None
) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"content-type": "application/json"} if body is not None else {}
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}{path}", data=data, headers=headers, method=method
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, {"raw": raw}


def _allocate(base_url: str, identity_id: str) -> tuple[int, dict, float]:
    t0 = time.monotonic()
    status, data = _req(base_url, "POST", "/allocate", {"identity_id": identity_id})
    return status, data, time.monotonic() - t0


def _destroy(base_url: str, cid: str) -> tuple[int, dict]:
    return _req(base_url, "DELETE", f"/containers/{cid}")


def _incus_decoys() -> list[dict]:
    out = subprocess.check_output(["incus", "list", "--format", "json"], text=True)
    return [r for r in json.loads(out) if DECOY_RE.match(r.get("name", ""))]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Warm pool soak test for Incus backend"
    )
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    parser.add_argument("--cycles", type=int, default=20)
    args = parser.parse_args()

    status, health = _req(args.url, "GET", "/health")
    if status != 200 or not health.get("backend_ready"):
        print(f"FAIL health check: {status} {health}")
        return 1
    print(f"Health OK: {health}")

    failures = 0
    for i in range(1, args.cycles + 1):
        if i % 4 == 0:
            # 2 concurrent allocations + verify 3rd hits 503 pool_empty
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [
                    pool.submit(_allocate, args.url, f"soak-{i}-a"),
                    pool.submit(_allocate, args.url, f"soak-{i}-b"),
                ]
                results = [f.result() for f in futures]
            cids: list[str] = []
            ok = True
            for st, body, dt in results:
                if st != 200 or body.get("reused") is not False:
                    print(f"FAIL cycle {i} concurrent alloc: {st} {body}")
                    ok = False
                else:
                    cids.append(body["container_id"])
            cap_ok = False
            if len(cids) == 2:
                st3, b3, _ = _allocate(args.url, f"soak-{i}-cap")
                cap_ok = st3 == 503 and b3.get("error", {}).get("code") == "pool_empty"
                if not cap_ok:
                    print(f"FAIL cycle {i} cap check: {st3} {b3}")
            for cid in cids:
                ds, db = _destroy(args.url, cid)
                if ds != 200 or not db.get("destroyed"):
                    print(f"FAIL cycle {i} destroy {cid}: {ds} {db}")
                    ok = False
            if ok and cap_ok:
                dts = ", ".join(f"{r[2]:.2f}s" for r in results)
                print(f"cycle {i:02d}/{args.cycles}: concurrent OK ({dts}, cap=503)")
            else:
                failures += 1
        else:
            st, body, dt = _allocate(args.url, f"soak-{i}")
            if st != 200 or body.get("reused") is not False:
                print(f"FAIL cycle {i} alloc: {st} {body}")
                failures += 1
                continue
            cid = body["container_id"]
            ds, db = _destroy(args.url, cid)
            if ds != 200 or not db.get("destroyed"):
                print(f"FAIL cycle {i} destroy {cid}: {ds} {db}")
                failures += 1
            else:
                print(
                    f"cycle {i:02d}/{args.cycles}: {cid} OK "
                    f"(alloc={dt:.2f}s, diff_saved={db.get('diff_saved')})"
                )

    print("Waiting 15s for warm pool refill...")
    time.sleep(15)

    decoys = _incus_decoys()
    by_state: dict[str, list[str]] = {}
    for d in decoys:
        state = d.get("config", {}).get("user.pool", "unknown")
        by_state.setdefault(state, []).append(d["name"])
    print(f"Pool state after soak: {by_state}")

    for bad_state in ("allocated", "creating", "destroying"):
        if by_state.get(bad_state):
            print(f"FAIL leaked {bad_state} containers: {by_state[bad_state]}")
            failures += 1

    warm = by_state.get("warm", [])
    if len(warm) < 1:
        print("FAIL no warm containers recovered after soak")
        failures += 1

    if failures:
        print(f"SOAK FAILED ({failures} failure(s))")
        return 1
    print(f"SOAK PASSED ({args.cycles} cycles, {len(warm)} warm ready, 0 leaks)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
