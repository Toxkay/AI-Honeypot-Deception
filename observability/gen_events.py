"""Test-event generator: fake events so A, B and C can check their logging.

    uv run python -m observability.gen_events --scenario attack
    uv run python -m observability.gen_events --scenario scan --stdout

--scenario attack  the demo story from the plan: /.env, SSH login, commands, end
--scenario scan    internet noise: probes and failed logins, no decoy
--stdout           print the events as JSON lines instead of sending them to Redis

Every event is built with common.events.Event, so it follows the contract.
"""

import argparse
import os
import time
import uuid

import redis

from common.events import Door, Event, EventType

STREAM = "events"
ATTACKER_IP = "203.0.113.9"  # a documentation address, not a real machine


def attack_scenario() -> list[Event]:
    sid, iid = f"sess-{uuid.uuid4().hex[:6]}", f"id-{uuid.uuid4().hex[:6]}"
    cid = f"decoy-{uuid.uuid4().hex[:8]}"
    web = {"door": Door.WEB, "identity_id": iid}
    ssh = {"door": Door.SSH, "identity_id": iid, "session_id": sid}
    internal = {"door": Door.INTERNAL, "identity_id": iid}

    def command(text: str, cwd: str = "/home/deploy") -> Event:
        return Event(
            type=EventType.SSH_COMMAND, payload={"command": text, "cwd": cwd}, **ssh
        )

    return [
        Event(
            type=EventType.WEB_REQUEST,
            payload={
                "method": "GET",
                "path": "/.env",
                "status_code": 200,
                "src_ip": ATTACKER_IP,
            },
            **web,
        ),
        Event(
            type=EventType.CREDENTIAL_ISSUED,
            payload={"username": "deploy", "source_ip": ATTACKER_IP},
            **web,
        ),
        Event(
            type=EventType.WEB_REQUEST,
            payload={
                "method": "GET",
                "path": "/admin",
                "status_code": 404,
                "src_ip": ATTACKER_IP,
            },
            **web,
        ),
        Event(
            type=EventType.SSH_AUTH_ATTEMPT,
            payload={"username": "deploy", "allowed": True, "reason": "generated"},
            **ssh,
        ),
        Event(
            type=EventType.GATE_DECISION,
            payload={
                "decision": "allow",
                "reason": "generated credential",
                "username": "deploy",
                "credential_kind": "generated",
                "src_ip": ATTACKER_IP,
            },
            **ssh,
        ),
        Event(
            type=EventType.CONTAINER_ALLOCATED,
            payload={"container_id": cid, "reused": False},
            **internal,
        ),
        Event(
            type=EventType.SESSION_STARTED,
            payload={
                "src_ip": ATTACKER_IP,
                "username": "deploy",
                "credential_kind": "generated",
                "container_id": cid,
            },
            **ssh,
        ),
        command("whoami"),
        command("ls -la"),
        command("cat ~/.aws/credentials"),
        command("find / -name id_rsa"),
        command("ls /var/backups"),
        Event(
            type=EventType.CONTAINER_RESOURCES,
            payload={
                "container_id": cid,
                "cpu_pct": 1.2,
                "mem_bytes": 52_428_800,
                "disk_bytes": 1_048_576,
                "processes": 7,
            },
            **internal,
        ),
        Event(
            type=EventType.SESSION_ENDED,
            payload={"reason": "client_disconnect", "duration_s": 312},
            **ssh,
        ),
        Event(
            type=EventType.CONTAINER_DESTROYED,
            payload={"container_id": cid, "diff_saved": True},
            **internal,
        ),
    ]


def scan_scenario() -> list[Event]:
    events = [
        Event(
            door=Door.WEB,
            type=EventType.WEB_REQUEST,
            payload={
                "method": "GET",
                "path": "/wp-login.php",
                "status_code": 404,
                "src_ip": ATTACKER_IP,
            },
        )
    ]
    for user in ("root", "admin", "test"):
        events.append(
            Event(
                door=Door.SSH,
                type=EventType.SSH_AUTH_ATTEMPT,
                payload={"username": user, "allowed": False, "reason": "bad password"},
            )
        )
    events.append(
        Event(
            door=Door.SSH,
            type=EventType.IP_BLOCKED,
            payload={
                "src_ip": ATTACKER_IP,
                "failures_in_window": 21,
                "block_duration_s": 900,
            },
        )
    )
    return events


SCENARIOS = {"attack": attack_scenario, "scan": scan_scenario}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scenario", choices=SCENARIOS, default="attack")
    ap.add_argument("--stdout", action="store_true", help="print JSON lines, no Redis")
    ap.add_argument("--delay", type=float, default=0.2, help="seconds between events")
    args = ap.parse_args()

    events = SCENARIOS[args.scenario]()
    r = None
    if not args.stdout:
        r = redis.Redis.from_url(
            os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0"), decode_responses=True
        )
    for e in events:
        if r is None:
            print(e.model_dump_json())
        else:
            r.xadd(STREAM, {"data": e.model_dump_json()})
            print(f"sent {e.type.value}")
            time.sleep(args.delay)


if __name__ == "__main__":
    main()
