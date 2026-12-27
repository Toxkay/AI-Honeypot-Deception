"""Pure functions, request validation and the HTTP layer. No Docker needed."""

import base64
import io
import tarfile

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.backends.docker_backend import DockerBackend, _parse_docker_time, build_tar
from app.errors import BackendError
from app.main import create_app
from app.models import AllocateRequest, Credential, InjectRequest
from app.paths import validate_path

from .fakes import FakeClient


# --------------------------------------------------------------------- paths
@pytest.mark.parametrize(
    "ok",
    [
        "/home/deploy/notes.txt",
        "/opt/backups/db.sql",
        "/var/www/index.html",
        "/tmp/x",
        "/srv/a/b/c",
    ],
)
def test_valid_paths(ok):
    assert validate_path(ok) == ok


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "x",
        "/",
        "/etc/x",
        "/home",
        "/home/",
        "/home/../x",
        "/home//x",
        "/opt/a\x00b",
        "/var/x",
    ],
)
def test_invalid_paths(bad):
    with pytest.raises(BackendError) as e:
        validate_path(bad)
    assert e.value.code == "path_invalid"


# -------------------------------------------------------------------- models
def test_inject_request_validation():
    good = {"path": "/opt/a", "content_b64": base64.b64encode(b"x").decode()}
    assert InjectRequest(**good).mode == "0644"
    for bad in (
        {"mode": "4755"},
        {"mode": "0999"},
        {"owner": "-x"},
        {"owner": "Root"},
        {"group": "a b"},
        {"content_b64": "not base64!!"},
    ):
        with pytest.raises(ValidationError):
            InjectRequest(**{**good, **bad})


# ----------------------------------------------------------------- build_tar
def test_build_tar_contents():
    data = build_tar(
        "/home/deploy/new/x.txt",
        b"hi",
        0o600,
        1001,
        1002,
        1_700_000_000,
        ["/home/deploy/new"],
    )
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        members = {m.name: m for m in tar.getmembers()}
    assert list(members) == ["home/deploy/new", "home/deploy/new/x.txt"]
    d, f = members["home/deploy/new"], members["home/deploy/new/x.txt"]
    assert d.isdir() and d.mode == 0o750 and (d.uid, d.gid) == (1001, 1002)
    assert f.isfile() and f.mode == 0o600 and f.size == 2 and f.mtime == 1_700_000_000


def test_parse_docker_time():
    assert _parse_docker_time("2026-12-01T06:52:00.123456789Z").year == 2026
    assert _parse_docker_time("2026-12-01T06:52:00Z").tzinfo is not None


# ---------------------------------------------------------------------- HTTP
@pytest.fixture
def http(tmp_path):
    backend = DockerBackend(
        client=FakeClient(str(tmp_path)), evidence_dir=str(tmp_path / "ev")
    )
    return TestClient(create_app(backend))


def body(text="hi", **kw):
    return {
        "path": "/opt/a.txt",
        "content_b64": base64.b64encode(text.encode()).decode(),
        **kw,
    }


def test_http_flow(http):
    r = http.post("/allocate", json={"identity_id": "pytest-http"})
    assert r.status_code == 200
    cid = r.json()["container_id"]
    assert (
        http.post("/allocate", json={"identity_id": "pytest-http"}).json()["reused"]
        is True
    )

    assert http.post(f"/containers/{cid}/inject", json=body()).json()["ok"] is True
    dup = http.post(f"/containers/{cid}/inject", json=body("again"))
    assert dup.status_code == 409
    assert dup.json() == {
        "error": {
            "code": "path_exists",
            "message": "/opt/a.txt already exists",
            "retryable": False,
        }
    }
    bad = http.post(f"/containers/{cid}/inject", json={**body(), "path": "/etc/passwd"})
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "path_invalid"

    assert http.get(f"/containers/{cid}/report").json()["state"] == "running"
    assert http.delete(f"/containers/{cid}").json()["destroyed"] is True
    assert http.delete(f"/containers/{cid}").json()["destroyed"] is True
    assert http.get(f"/containers/{cid}/report").status_code == 404


def test_http_list_containers(http):
    empty = http.get("/containers")
    assert empty.status_code == 200
    assert empty.json() == {"containers": []}

    c1 = http.post("/allocate", json={"identity_id": "pytest-list-1"}).json()
    c2 = http.post("/allocate", json={"identity_id": "pytest-list-2"}).json()

    r = http.get("/containers")
    assert r.status_code == 200
    by_id = {c["container_id"]: c for c in r.json()["containers"]}
    assert set(by_id) == {c1["container_id"], c2["container_id"]}
    assert by_id[c1["container_id"]]["identity_id"] == "pytest-list-1"
    assert by_id[c1["container_id"]]["state"] == "running"
    assert by_id[c1["container_id"]]["ip"] == c1["ip"]
    assert by_id[c1["container_id"]]["created_at"]

    assert http.delete(f"/containers/{c1['container_id']}").status_code == 200
    after = http.get("/containers").json()["containers"]
    assert [c["container_id"] for c in after] == [c2["container_id"]]


def test_http_incus_unknown_container_is_404(monkeypatch):
    """With BACKEND=incus the four Task 5 routes answer in the contract error format."""
    from app.backends import incus_backend

    monkeypatch.setenv("POOL_SIZE", "0")  # the pool builds nothing
    monkeypatch.setattr(incus_backend, "_list_decoys", list)  # never calls incus
    backend = incus_backend.IncusBackend()
    try:
        client = TestClient(create_app(backend))
        body = {"path": "/home/x.txt", "content_b64": "eA=="}
        assert (
            client.post("/containers/decoy-0000a001/inject", json=body).status_code
            == 404
        )
        assert client.get("/containers").json() == {"containers": []}
        assert client.get("/containers/decoy-0000a001/report").status_code == 404
        r = client.delete("/containers/decoy-0000a001")  # idempotent
        assert r.status_code == 200 and r.json()["destroyed"] is True
    finally:
        backend.close()  # stop the background threads


# ------------------------------------------------- runtime not reachable
def test_no_docker_daemon_gives_clear_error(monkeypatch):
    """No Docker daemon: a 503 in the contract's error format, not a stack trace."""
    from docker.errors import DockerException

    def boom():
        raise DockerException("Error while fetching server API version")

    monkeypatch.setattr("app.main.get_backend", boom)
    http = TestClient(create_app())
    r = http.post("/allocate", json={"identity_id": "x"})
    assert r.status_code == 503
    err = r.json()["error"]
    assert err["code"] == "backend_unavailable"
    assert err["retryable"] is True
    assert "docker ps" in err["message"]


def test_health_reports_backend_not_ready(monkeypatch):
    from docker.errors import DockerException

    def boom():
        raise DockerException("no socket")

    monkeypatch.setattr("app.main.get_backend", boom)
    body = TestClient(create_app()).get("/health").json()
    assert body["status"] == "degraded"
    assert body["backend_ready"] is False


def test_credential_and_allocate_request_validation(http):
    secret = "UniqueSecretPass987!"
    for user in ("deploy", "admin", "backup"):
        cred = Credential(username=user, password=secret)
        assert cred.username == user
        assert secret not in repr(cred)

    req = AllocateRequest(
        identity_id="id-cred-1",
        credentials=[Credential(username="deploy", password=secret)],
    )
    assert req.credentials and req.credentials[0].username == "deploy"

    for bad in (
        {"username": "root", "password": secret},
        {"username": "mfahmy", "password": secret},
        {"username": "deploy", "password": ""},
        {"username": "deploy", "password": "a" * 129},
        {"username": "deploy", "password": "bad\nline"},
        {"username": "deploy", "password": "bad\rline"},
        {"username": "deploy", "password": "bad\x00null"},
    ):
        with pytest.raises(ValidationError):
            Credential(**bad)

    r_ok = http.post(
        "/allocate",
        json={
            "identity_id": "pytest-cred-http",
            "credentials": [{"username": "deploy", "password": secret}],
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["reused"] is False

    bad_pw = "DoNotEchoThisPw\nLine2"
    r_bad = http.post(
        "/allocate",
        json={
            "identity_id": "pytest-cred-bad",
            "credentials": [{"username": "deploy", "password": bad_pw}],
        },
    )
    assert r_bad.status_code == 422
    assert r_bad.json()["error"]["code"] == "invalid_request"
    assert "DoNotEchoThisPw" not in r_bad.text
