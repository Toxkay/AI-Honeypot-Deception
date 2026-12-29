"""Phase 3 Task 1 live smoke test for the Incus controller.

Exercises every Phase 2 endpoint in sequence against a running Incus controller:
  1. GET /health
  2. POST /allocate (with optional credentials)
  3. GET /containers
  4. POST /containers/{id}/inject
  5. GET /containers/{id}/report
  6. sync_status.json freshness inside the container
  7. DELETE /containers/{id} (checks diff_saved=True; always runs in finally)

Example (on Incus-Test):
    python3 deploy/smoke_test.py --url http://127.0.0.1:8080
"""

from __future__ import annotations

import argparse
import base64
import json
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime

SYNC_STATUS_PATH = "/opt/portal/data/sync_status.json"
SYNC_FMT = "%Y-%m-%dT%H:%M:%SZ"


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


def main() -> int:
    parser = argparse.ArgumentParser(description="Phase 3 Task 1 controller smoke test")
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    args = parser.parse_args()
    url = args.url

    st, health = _req(url, "GET", "/health")
    if st != 200 or health.get("backend") != "incus" or not health.get("backend_ready"):
        print(f"FAIL /health: {st} {health}")
        return 1
    print(f"PASS /health: {health}")

    identity = f"phase3-smoke-{int(datetime.now(UTC).timestamp())}"
    st, alloc = _req(
        url,
        "POST",
        "/allocate",
        {
            "identity_id": identity,
            "credentials": [{"username": "deploy", "password": "SmokeTestPw!29"}],
        },
    )
    if st != 200 or alloc.get("reused") is not False:
        print(f"FAIL /allocate: {st} {alloc}")
        return 1
    cid = alloc["container_id"]
    print(f"PASS /allocate: {cid} ip={alloc['ip']} reused=False")

    ok = True
    try:
        st, listed = _req(url, "GET", "/containers")
        ids = {
            c["container_id"]: c["identity_id"] for c in listed.get("containers", [])
        }
        if st != 200 or ids.get(cid) != identity:
            print(f"FAIL /containers: {st} {listed}")
            ok = False
        else:
            print(f"PASS /containers: {cid} listed")

        mtime = "2026-11-15T10:30:00Z"
        st, inj = _req(
            url,
            "POST",
            f"/containers/{cid}/inject",
            {
                "path": "/tmp/smoke_check.txt",
                "content_b64": base64.b64encode(b"smoke-ok\n").decode("ascii"),
                "owner": "deploy",
                "group": "deploy",
                "mode": "0640",
                "mtime": mtime,
            },
        )
        if st != 200 or not inj.get("ok") or inj.get("mtime_set") is not True:
            print(f"FAIL /inject: {st} {inj}")
            ok = False
        else:
            print(f"PASS /inject: {inj}")

        st, rep = _req(url, "GET", f"/containers/{cid}/report")
        res = rep.get("resources", {})
        if (
            st != 200
            or rep.get("state") != "running"
            or res.get("mem_bytes", 0) <= 0
            or res.get("processes", 0) <= 0
        ):
            print(f"FAIL /report: {st} {rep}")
            ok = False
        else:
            print(
                f"PASS /report: state={rep['state']} mem={res['mem_bytes']} "
                f"procs={res['processes']}"
            )

        raw = subprocess.check_output(
            ["incus", "exec", cid, "--", "cat", "--", SYNC_STATUS_PATH],
            text=True,
            timeout=15,
        )
        sync_data = json.loads(raw)
        ts_str = sync_data.get("last_sync_at", "")
        ts = datetime.strptime(ts_str, SYNC_FMT).replace(tzinfo=UTC)
        age_s = abs((datetime.now(UTC) - ts).total_seconds())
        if not ts_str.endswith("Z") or age_s > 120:
            print(f"FAIL sync_status.json: {sync_data} (age={age_s:.0f}s)")
            ok = False
        else:
            print(f"PASS sync_status.json: last_sync_at={ts_str} (age={age_s:.0f}s)")
    finally:
        st, destroyed = _req(url, "DELETE", f"/containers/{cid}")
        if (
            st != 200
            or not destroyed.get("destroyed")
            or not destroyed.get("diff_saved")
        ):
            print(f"FAIL /destroy: {st} {destroyed}")
            ok = False
        else:
            print(f"PASS /destroy: {destroyed}")

    if not ok:
        print("SMOKE TEST FAILED")
        return 1
    print("SMOKE TEST PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
