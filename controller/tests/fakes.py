"""A tiny fake of the parts of the Docker SDK that DockerBackend uses.

It lets the contract tests run on any machine, without Docker. Each fake container
is a folder on disk. Paths that start with "/" are mapped into that folder, and
the shell commands the backend runs (test, readlink, getent, chown, stat ...)
run for real against it. It is a test aid, not a replacement for the real thing:
the same tests also run against real Docker when it is available.
"""

import builtins
import io
import os
import subprocess
import tarfile
from collections import namedtuple

from docker.errors import DockerException, NotFound

ExecResult = namedtuple("ExecResult", "exit_code output")


class FakeContainer:
    def __init__(self, name: str, labels: dict, root: str, owner: "FakeContainers"):
        self.name = name
        self.id = "f" * 64
        self.labels = labels
        self.status = "running"
        self.root = root
        self._owner = owner
        self.fail_chown = False
        self.fail_remove = False
        self.owners = {}  # path -> (uid, gid), since a normal user cannot really chown
        self.attrs = {
            "Created": "2026-12-01T06:52:00.123456789Z",
            "State": {"StartedAt": "2026-12-01T06:52:01.123456789Z"},
            "NetworkSettings": {"Networks": {"bridge": {"IPAddress": "172.17.0.2"}}},
        }
        for d in ("home", "opt", "tmp", "srv", "etc", "var/www"):
            os.makedirs(os.path.join(root, d), exist_ok=True)

    def reload(self):
        pass

    def _map(self, arg: str) -> str:
        return os.path.join(self.root, arg.lstrip("/")) if arg.startswith("/") else arg

    def exec_run(self, cmd):
        if cmd[0] == "chown":
            if self.fail_chown:
                return ExecResult(1, b"chown: operation not permitted")
            args = [a for a in cmd[1:] if a not in ("-h", "--")]
            uid, gid = args[0].split(":")
            for p in args[1:]:
                self.owners[self._map(p)] = (uid, gid)
            return ExecResult(0, b"")
        if cmd[0] == "stat":  # report the recorded owner instead of the real one
            owner = self.owners.get(self._map(cmd[-1]))
            if owner:
                uid, gid = owner
                user = "root" if uid == "0" else uid
                group = "root" if gid == "0" else gid
                cmd = [
                    a.replace("%u", uid)
                    .replace("%g", gid)
                    .replace("%U", user)
                    .replace("%G", group)
                    for a in cmd
                ]
        if cmd[:2] == ["sh", "-c"]:
            argv = ["sh", "-c", cmd[2], cmd[3], *[self._map(a) for a in cmd[4:]]]
        else:
            argv = [cmd[0], *[self._map(a) for a in cmd[1:]]]
        p = subprocess.run(argv, check=False, capture_output=True)
        out = p.stdout
        if cmd[0] == "readlink":  # show container paths, not host paths
            out = out.replace(self.root.encode(), b"")
            if not out.strip():
                out = b"/\n"
        return ExecResult(p.returncode, out + p.stderr)

    def put_archive(self, path: str, data: bytes) -> bool:
        dest = self._map(path)
        os.makedirs(dest, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            tar.extractall(dest, filter="fully_trusted")
        return True

    def diff(self):
        return [{"Path": "/home", "Kind": 1}]

    def stats(self, stream=False):
        return {
            "cpu_stats": {
                "cpu_usage": {"total_usage": 200},
                "system_cpu_usage": 2000,
                "online_cpus": 2,
            },
            "precpu_stats": {
                "cpu_usage": {"total_usage": 100},
                "system_cpu_usage": 1000,
            },
            "memory_stats": {"usage": 12345},
            "pids_stats": {"current": 3},
        }

    def remove(self, force=False, **kwargs):
        if self.fail_remove:
            raise DockerException("remove failed (test)")
        self._owner.items.pop(self.name, None)


class FakeContainers:
    def __init__(self, base: str):
        self.base = base
        self.items: dict[str, FakeContainer] = {}

    def run(self, image, command=None, name=None, detach=True, labels=None, **kwargs):
        root = os.path.join(self.base, name)
        os.makedirs(root, exist_ok=True)
        c = FakeContainer(name, dict(labels or {}), root, self)
        self.items[name] = c
        return c

    def get(self, name):
        if name not in self.items:
            raise NotFound(f"no such container: {name}")
        return self.items[name]

    def list(self, all=False, filters=None):
        include_stopped = all  # the Docker SDK names this argument "all"
        wanted = dict(item.split("=", 1) for item in (filters or {}).get("label", []))
        return [
            c
            for c in self.items.values()
            if (include_stopped or c.status == "running")
            and builtins.all(c.labels.get(k) == v for k, v in wanted.items())
        ]


class _FakeApi:
    def containers(self, all=False, size=False, filters=None):
        return [{"SizeRw": 4096}]


class FakeClient:
    def __init__(self, base: str):
        self.containers = FakeContainers(base)
        self.api = _FakeApi()
