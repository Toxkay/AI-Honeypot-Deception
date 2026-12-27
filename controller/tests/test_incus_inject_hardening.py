"""Task 5 real-Incus inject hardening tests against golden-base.

Skipped unless RUN_INCUS_TESTS=1 is set (with PROXY_PUBLIC_KEY set and Incus ready).
Run on Incus-Test with:
  sudo env RUN_INCUS_TESTS=1 PROXY_PUBLIC_KEY="$(cat ~/proxy_test_key.pub)" \
    .venv/bin/python -m pytest controller/tests/test_incus_inject_hardening.py -q
"""

import base64
import os
import subprocess
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from app.backends.incus_backend import INCUS_BIN, POOL_KEY, IncusBackend, _incus
from app.main import create_app

pytestmark = pytest.mark.skipif(
    os.getenv("RUN_INCUS_TESTS") != "1",
    reason="set RUN_INCUS_TESTS=1 to run inject hardening tests against real golden-base",
)

BASELINE_FILES = (
    "/home/deploy/HANDOVER.txt",
    "/opt/portal/data/portal.db",
)


def _b64(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return base64.b64encode(raw).decode("ascii")


def _exec(cid: str, *cmd: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [INCUS_BIN, "exec", cid, "--", *cmd],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )


def _stat(cid: str, path: str) -> tuple[str, str, int]:
    r = _exec(cid, "stat", "-c", "%a %U:%G %Y", "--", path)
    assert r.returncode == 0, f"stat failed for {path}: {r.stderr}"
    mode, owner_group, mtime = r.stdout.strip().split()
    return mode, owner_group, int(mtime)


def _sha256(cid: str, path: str) -> str:
    r = _exec(cid, "sha256sum", "--", path)
    assert r.returncode == 0, f"sha256sum failed for {path}: {r.stderr}"
    return r.stdout.strip().split()[0]


@pytest.fixture(scope="module")
def live_env(tmp_path_factory):
    backend = IncusBackend(evidence_dir=str(tmp_path_factory.mktemp("ev")))
    client = TestClient(create_app(backend))
    resp = client.post(
        "/allocate", json={"identity_id": f"task5-{uuid.uuid4().hex[:8]}"}
    )
    assert resp.status_code == 200, resp.text
    cid = resp.json()["container_id"]
    baseline = {
        path: (_sha256(cid, path), _stat(cid, path)[2]) for path in BASELINE_FILES
    }
    try:
        yield client, backend, cid, baseline
    finally:
        backend.destroy(cid)
        backend.close()


def test_c_real_paths_owners_modes_parents_and_mtime(live_env):
    client, _, cid, _ = live_env

    aws_mtime = datetime(2026, 11, 15, 10, 30, 0, tzinfo=UTC)
    r1 = client.post(
        f"/containers/{cid}/inject",
        json={
            "path": "/home/deploy/.aws/credentials",
            "content_b64": _b64("[default]\naws_access_key_id=VSLK0123456789ABCDEF\n"),
            "owner": "deploy",
            "group": "deploy",
            "mode": "0600",
            "mtime": aws_mtime.isoformat(),
        },
    )
    assert r1.status_code == 200, r1.text
    assert r1.json()["mtime_set"] is True
    assert _stat(cid, "/home/deploy/.aws")[:2] == ("750", "deploy:deploy")
    assert _stat(cid, "/home/deploy/.aws/credentials") == (
        "600",
        "deploy:deploy",
        int(aws_mtime.timestamp()),
    )

    csv_mtime = datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC)
    r2 = client.post(
        f"/containers/{cid}/inject",
        json={
            "path": "/opt/backups/archive/q4_export.csv",
            "content_b64": _b64("code,name\nCUST-001,Alpha\n"),
            "owner": "backup",
            "group": "backup",
            "mode": "0640",
            "mtime": csv_mtime.isoformat(),
        },
    )
    assert r2.status_code == 200, r2.text
    assert _stat(cid, "/opt/backups/archive")[:2] == ("750", "backup:backup")
    assert _stat(cid, "/opt/backups/archive/q4_export.csv") == (
        "640",
        "backup:backup",
        int(csv_mtime.timestamp()),
    )

    r3 = client.post(
        f"/containers/{cid}/inject",
        json={
            "path": "/home/mfahmy/notes/audit_2026.txt",
            "content_b64": _b64("Q4 access review note\n"),
            "owner": "mfahmy",
            "group": "mfahmy",
            "mode": "0640",
        },
    )
    assert r3.status_code == 200, r3.text
    assert _stat(cid, "/home/mfahmy/notes")[:2] == ("750", "mfahmy:mfahmy")
    assert _stat(cid, "/home/mfahmy/notes/audit_2026.txt")[:2] == (
        "640",
        "mfahmy:mfahmy",
    )

    script_body = "#!/bin/sh\necho rotating logs\n"
    raw_b64 = _b64(script_body)
    wrapped_b64 = "\n".join(raw_b64[i : i + 16] for i in range(0, len(raw_b64), 16))
    r4 = client.post(
        f"/containers/{cid}/inject",
        json={
            "path": "/opt/backups/scripts/rotate.sh",
            "content_b64": wrapped_b64,
            "owner": "root",
            "group": "portal",
            "mode": "0750",
        },
    )
    assert r4.status_code == 200, r4.text
    assert _stat(cid, "/opt/backups/scripts")[:2] == ("750", "root:portal")
    assert _stat(cid, "/opt/backups/scripts/rotate.sh")[:2] == ("750", "root:portal")
    cat = _exec(cid, "cat", "--", "/opt/backups/scripts/rotate.sh")
    assert cat.returncode == 0 and cat.stdout == script_body


def test_nonexistent_owner_and_group_fail_cleanly(live_env):
    client, _, cid, _ = live_env
    for path, owner, group in (
        ("/tmp/bad_owner.txt", "ghostuser", "root"),
        ("/tmp/bad_group.txt", "root", "ghostgroup"),
    ):
        r = client.post(
            f"/containers/{cid}/inject",
            json={
                "path": path,
                "content_b64": _b64("nope"),
                "owner": owner,
                "group": group,
                "mode": "0644",
            },
        )
        assert r.status_code == 502, r.text
        assert r.json()["error"]["code"] == "inject_failed"
        assert _exec(cid, "test", "-e", path).returncode != 0


def test_path_exists_refuses_overwrite_and_preserves_baseline(live_env):
    client, _, cid, baseline = live_env
    r = client.post(
        f"/containers/{cid}/inject",
        json={
            "path": "/home/deploy/HANDOVER.txt",
            "content_b64": _b64("overwritten"),
            "owner": "deploy",
            "group": "deploy",
            "mode": "0640",
        },
    )
    assert r.status_code == 409, r.text
    assert r.json()["error"]["code"] == "path_exists"
    orig_sha, orig_mtime = baseline["/home/deploy/HANDOVER.txt"]
    assert _sha256(cid, "/home/deploy/HANDOVER.txt") == orig_sha
    assert _stat(cid, "/home/deploy/HANDOVER.txt")[2] == orig_mtime

    first = client.post(
        f"/containers/{cid}/inject",
        json={
            "path": "/tmp/once.txt",
            "content_b64": _b64("original"),
            "owner": "root",
            "group": "root",
            "mode": "0644",
        },
    )
    assert first.status_code == 200, first.text
    second = client.post(
        f"/containers/{cid}/inject",
        json={
            "path": "/tmp/once.txt",
            "content_b64": _b64("replacement"),
            "owner": "root",
            "group": "root",
            "mode": "0644",
        },
    )
    assert second.status_code == 409, second.text
    assert second.json()["error"]["code"] == "path_exists"
    assert _exec(cid, "cat", "--", "/tmp/once.txt").stdout == "original"


def test_symlink_escape_and_dangling_symlink_refused(live_env):
    client, _, cid, _ = live_env
    assert _exec(cid, "ln", "-sfn", "/etc", "/home/deploy/escape").returncode == 0
    assert _exec(cid, "ln", "-sfn", "/tmp/nope", "/tmp/dangling").returncode == 0

    r_escape = client.post(
        f"/containers/{cid}/inject",
        json={
            "path": "/home/deploy/escape/pwn.txt",
            "content_b64": _b64("bad"),
            "owner": "deploy",
            "group": "deploy",
            "mode": "0644",
        },
    )
    assert r_escape.status_code == 422, r_escape.text
    assert r_escape.json()["error"]["code"] == "path_invalid"

    r_dangling = client.post(
        f"/containers/{cid}/inject",
        json={
            "path": "/tmp/dangling",
            "content_b64": _b64("bad"),
            "owner": "root",
            "group": "root",
            "mode": "0644",
        },
    )
    assert r_dangling.status_code == 409, r_dangling.text
    assert r_dangling.json()["error"]["code"] == "path_exists"


def test_setuid_and_5mib_cap_refused(live_env):
    client, _, cid, _ = live_env
    for bad_mode in ("4755", "2755", "1777"):
        r = client.post(
            f"/containers/{cid}/inject",
            json={
                "path": "/tmp/special.sh",
                "content_b64": _b64("#!/bin/sh\n"),
                "owner": "root",
                "group": "root",
                "mode": bad_mode,
            },
        )
        assert r.status_code == 422, r.text
        assert r.json()["error"]["code"] == "invalid_request"

    too_big = client.post(
        f"/containers/{cid}/inject",
        json={
            "path": "/tmp/toobig.bin",
            "content_b64": _b64(b"x" * (5 * 1024 * 1024 + 1)),
            "owner": "root",
            "group": "root",
            "mode": "0644",
        },
    )
    assert too_big.status_code == 422, too_big.text
    assert too_big.json()["error"]["code"] == "invalid_request"

    one_mib = client.post(
        f"/containers/{cid}/inject",
        json={
            "path": "/tmp/onemib.bin",
            "content_b64": _b64(b"a" * (1024 * 1024)),
            "owner": "root",
            "group": "root",
            "mode": "0644",
        },
    )
    assert one_mib.status_code == 200, one_mib.text


def test_concurrent_injects_and_same_path_race(live_env):
    client, _, cid, _ = live_env

    def post_unique(i: int):
        return (
            i,
            client.post(
                f"/containers/{cid}/inject",
                json={
                    "path": f"/tmp/conc/f{i}.txt",
                    "content_b64": _b64(f"payload-{i}"),
                    "owner": "root",
                    "group": "root",
                    "mode": "0644",
                },
            ),
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(post_unique, range(8)))
    for i, resp in results:
        assert resp.status_code == 200, resp.text
        assert _exec(cid, "cat", "--", f"/tmp/conc/f{i}.txt").stdout == f"payload-{i}"

    def post_race(i: int):
        return client.post(
            f"/containers/{cid}/inject",
            json={
                "path": "/tmp/conc/race.txt",
                "content_b64": _b64(f"winner-{i}"),
                "owner": "root",
                "group": "root",
                "mode": "0644",
            },
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        race_results = list(pool.map(post_race, range(4)))
    statuses = sorted(r.status_code for r in race_results)
    assert statuses == [200, 409, 409, 409]
    for r in race_results:
        if r.status_code == 409:
            assert r.json()["error"]["code"] == "path_exists"


def test_baseline_files_unchanged_after_all_injects(live_env):
    _, _, cid, baseline = live_env
    for path, (orig_sha, orig_mtime) in baseline.items():
        assert _sha256(cid, path) == orig_sha
        assert _stat(cid, path)[2] == orig_mtime


def test_inject_during_destroying_returns_not_found(live_env):
    client, backend, _, _ = live_env
    extra = client.post(
        "/allocate", json={"identity_id": f"task5-del-{uuid.uuid4().hex[:8]}"}
    )
    assert extra.status_code == 200, extra.text
    extra_cid = extra.json()["container_id"]
    try:
        _incus("config", "set", extra_cid, f"{POOL_KEY}=destroying")
        r = client.post(
            f"/containers/{extra_cid}/inject",
            json={
                "path": "/tmp/during_destroy.txt",
                "content_b64": _b64("should fail"),
                "owner": "root",
                "group": "root",
                "mode": "0644",
            },
        )
        assert r.status_code == 404, r.text
        assert r.json()["error"]["code"] == "not_found"
    finally:
        backend.destroy(extra_cid)
