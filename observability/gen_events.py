"""Test-event generator: fake events so Sonosy, Karen and Mahmoud can check their logging.

    uv run python -m observability.gen_events --scenario attack
    uv run python -m observability.gen_events --scenario scan --stdout

--scenario attack  the demo story from the plan: /.env, SSH login, commands, a
                   planted honeytoken that is read and then used, session end
--scenario scan    internet noise: probes and failed logins, no decoy
--stdout           print the messages as `stream<TAB>json` instead of sending them

The events are built with common.events.Event, so they follow the contract. The
attack scenario also includes the Brain's profile and action messages, in the format
of brain/BRAIN.md, so the dashboard has something to show.
"""

import argparse
import json
import os
import time
import uuid
from datetime import UTC, datetime
from typing import NamedTuple

import redis

from common.events import Door, Event, EventType

STREAM = "events"
ATTACKER_IP = "203.0.113.9"  # a documentation address, not a real machine


class Scenario(NamedTuple):
    events: list[Event]  # sent to the `events` stream, in order
    messages: list[tuple[str, dict]]  # (stream, wrapper) for `profiles` and `actions`


def _wrapper(session_id: str, identity_id: str, **body) -> dict:
    return {
        "schema_version": "0.2",
        "session_id": session_id,
        "identity_id": identity_id,
        "ts": datetime.now(UTC).isoformat(),
        **body,
    }


def attack_scenario() -> Scenario:
    sid, iid = f"sess-{uuid.uuid4().hex[:6]}", f"id-{uuid.uuid4().hex[:6]}"
    cid = f"decoy-{uuid.uuid4().hex[:8]}"
    token = f"awskey-{uuid.uuid4().hex[:8]}"
    web = {"door": Door.WEB, "identity_id": iid}
    ssh = {"door": Door.SSH, "identity_id": iid, "session_id": sid}
    internal = {"door": Door.INTERNAL, "identity_id": iid}

    def command(text: str, cwd: str = "/home/deploy") -> Event:
        return Event(
            type=EventType.SSH_COMMAND, payload={"command": text, "cwd": cwd}, **ssh
        )

    events = [
        Event(
            type=EventType.CREDENTIAL_ISSUED,
            payload={"username": "deploy", "source_ip": ATTACKER_IP},
            **web,
        ),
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
        Event(  # the injector plants a canary and registers it before the attacker can read it
            type=EventType.HONEYTOKEN_PLANTED,
            payload={
                "token_id": token,
                "kind": "aws_key",
                "path": "/home/deploy/.aws/credentials",
            },
            door=Door.INTERNAL,
            identity_id=iid,
            session_id=sid,
        ),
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
        Event(  # the Brain writes the case summary when the session has ended
            type=EventType.SOC_SUMMARY,
            payload={
                "headline": "Credential hunter moved from the web door to SSH and read an AWS key",
                "goal": "credential_hunting",
                "key_events": [
                    "GET /.env",
                    "SSH login with the issued credential",
                    "read ~/.aws/credentials",
                    "searched for private keys and backups",
                ],
                "severity": "high",
            },
            door=Door.INTERNAL,
            identity_id=iid,
            session_id=sid,
        ),
        Event(  # later, the stolen key is used from outside and calls the callback
            type=EventType.HONEYTOKEN_USED,
            payload={
                "token_id": token,
                "source": "callback",
                "src_ip": ATTACKER_IP,
                "user_agent": "aws-cli/2.15",
            },
            door=Door.WEB,
        ),
    ]
    messages = [
        (
            "profiles",
            _wrapper(
                sid,
                iid,
                profile={
                    "schema_version": "0.2",
                    "actor_type": "human",
                    "goal": "credential_hunting",
                    "target_keywords": ["aws", ".ssh", "backups"],
                    "skill_level": "medium",
                    "domain": "both",
                    "environment": "ubuntu-server",
                    "confidence": 0.62,
                    "events_seen": 4,
                },
            ),
        ),
        (
            "actions",
            _wrapper(
                sid,
                iid,
                proposal={
                    "schema_version": "0.2",
                    "action": "flag_for_soc",
                    "rationale": "The attacker is reading credential files.",
                    "severity": "medium",
                },
            ),
        ),
    ]
    return Scenario(events, messages)


def scan_scenario() -> Scenario:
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
    return Scenario(events, [])


SCENARIOS = {"attack": attack_scenario, "scan": scan_scenario}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scenario", choices=SCENARIOS, default="attack")
    ap.add_argument(
        "--stdout", action="store_true", help="print the messages, no Redis"
    )
    ap.add_argument("--delay", type=float, default=0.2, help="seconds between messages")
    args = ap.parse_args()

    scenario = SCENARIOS[args.scenario]()
    items = [(STREAM, e.model_dump_json()) for e in scenario.events]
    items += [(stream, json.dumps(body)) for stream, body in scenario.messages]
    r = None
    if not args.stdout:
        r = redis.Redis.from_url(
            os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0"), decode_responses=True
        )
    for stream, data in items:
        if r is None:
            print(f"{stream}\t{data}")
        else:
            r.xadd(stream, {"data": data})
            print(f"sent to {stream}")
            time.sleep(args.delay)


if __name__ == "__main__":
    main()
