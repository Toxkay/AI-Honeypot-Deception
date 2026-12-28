import json

import httpx
import pytest

from brain import llm
from brain.contracts import ActionMessage, ProfileMessage
from brain.state import BrainEngine
from common.events import Door, Event, EventType


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.setenv("LLM_PROVIDER", "stub")
    llm.reset_runtime_state()
    yield
    llm.reset_runtime_state()


def _labelled_event(
    *,
    session_id: str | None = "s1",
    identity_id: str | None = "id1",
    source_event_id: str = "ev-1",
    source_type: str = "ssh_command",
    text: str = "cat ~/.aws/credentials",
    labelled: bool = True,
    technique_id: str | None = "T1552.001",
    goal_hint: str = "credential_hunting",
    rule_confidence: float = 0.5,
    rules: list[str] | None = None,
) -> Event:
    return Event(
        door=Door.INTERNAL,
        type=EventType.EVENT_LABELLED,
        session_id=session_id,
        identity_id=identity_id,
        payload={
            "source_event_id": source_event_id,
            "source_type": source_type,
            "text": text,
            "labelled": labelled,
            "technique_id": technique_id,
            "goal_hint": goal_hint,
            "rule_confidence": rule_confidence,
            "rules": rules
            if rules is not None
            else (["SSH-CRED-AWS"] if labelled else []),
        },
    )


def _fail_ollama(monkeypatch):
    def fail_connect(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("ollama down", request=request)

    transport = httpx.MockTransport(fail_connect)
    orig_post = llm._http_post_json
    monkeypatch.setattr(
        llm,
        "_http_post_json",
        lambda url, payload, **kw: orig_post(
            url, payload, **{**kw, "transport": transport}
        ),
    )
    monkeypatch.setenv("LLM_PROVIDER", "ollama")


def test_pre_auth_events_are_skipped():
    engine = BrainEngine()
    out = engine.process_event(_labelled_event(session_id=None, identity_id=None))
    assert out.profile_message is None
    assert out.action_message is None
    assert engine.active_session_count == 0


def test_pre_session_env_fetch_and_cross_door_sessions_merge_by_identity():
    engine = BrainEngine()
    # Pre-session GET /.env carries identity_id with session_id=None.
    pre_out = engine.process_event(
        _labelled_event(
            session_id=None,
            identity_id="id-shared",
            source_event_id="web-env",
            source_type="web_request",
            text="/.env",
            rule_confidence=0.85,
            rules=["WEB-CRED-ENV"],
        )
    )
    assert pre_out.profile_message is None
    assert pre_out.action_message is None
    assert engine.active_session_count == 1

    # SSH session attaches and shares the buffered GET /.env event.
    engine.process_event(
        Event(
            door=Door.SSH,
            type=EventType.SESSION_STARTED,
            session_id="ssh-1",
            identity_id="id-shared",
            payload={"username": "deploy", "credential_kind": "generated"},
        )
    )
    ssh_out = engine.process_event(
        _labelled_event(
            session_id="ssh-1",
            identity_id="id-shared",
            source_event_id="ssh-aws",
            source_type="ssh_command",
            text="cat ~/.aws/credentials",
            rule_confidence=0.5,
        )
    )
    assert ssh_out.profile_message is not None
    assert ssh_out.profile_message.session_id == "ssh-1"
    assert ssh_out.profile_message.identity_id == "id-shared"
    assert engine.get_session("ssh-1").total_labelled_events == 2
    assert engine.get_session("ssh-1").doors_seen == {"web", "ssh"}

    # Concurrent web session shares the same identity state.
    engine.process_event(
        Event(
            door=Door.WEB,
            type=EventType.SESSION_STARTED,
            session_id="web-1",
            identity_id="id-shared",
            payload={"username": "deploy", "credential_kind": "generated"},
        )
    )
    assert engine.get_session("web-1") is engine.get_session("ssh-1")

    # Ending only one session keeps identity alive until the last session ends.
    engine.process_event(
        Event(
            door=Door.SSH,
            type=EventType.SESSION_ENDED,
            session_id="ssh-1",
            identity_id="id-shared",
            payload={"reason": "client_disconnect", "duration_s": 10},
        )
    )
    assert engine.get_session("ssh-1") is None
    assert engine.get_session("web-1") is not None
    assert engine.active_session_count == 1

    engine.process_event(
        Event(
            door=Door.WEB,
            type=EventType.SESSION_ENDED,
            session_id="web-1",
            identity_id="id-shared",
            payload={"reason": "idle_timeout", "duration_s": 20},
        )
    )
    assert engine.active_session_count == 0


def test_profile_triggers_at_three_events_and_reprofiles_every_two():
    engine = BrainEngine()
    # Events 1 and 2 have confidence 0.5 (< 0.80 early threshold) -> no profile yet.
    out1 = engine.process_event(
        _labelled_event(source_event_id="e1", rule_confidence=0.5)
    )
    out2 = engine.process_event(
        _labelled_event(source_event_id="e2", rule_confidence=0.5)
    )
    assert out1.profile_message is None
    assert out2.profile_message is None

    # Event 3 reaches min_events_for_profile=3 -> emits profile + first action.
    out3 = engine.process_event(
        _labelled_event(source_event_id="e3", rule_confidence=0.5)
    )
    assert isinstance(out3.profile_message, ProfileMessage)
    assert out3.profile_message.profile.events_seen == 3
    assert isinstance(out3.action_message, ActionMessage)

    # Event 4: cooldown/reprofile interval not reached yet.
    out4 = engine.process_event(
        _labelled_event(source_event_id="e4", rule_confidence=0.5)
    )
    assert out4.profile_message is None
    assert out4.action_message is None

    # Event 5: +2 events -> re-profiles; back-to-back duplicate stub action is suppressed.
    out5 = engine.process_event(
        _labelled_event(source_event_id="e5", rule_confidence=0.5)
    )
    assert isinstance(out5.profile_message, ProfileMessage)
    assert out5.profile_message.profile.events_seen == 5
    assert out5.action_message is None  # duplicate (add_file, aws_credentials) deduped


def test_early_profile_triggers_on_high_rule_confidence_and_deduplicates_source_ids():
    engine = BrainEngine()
    ev = _labelled_event(source_event_id="dup-1", rule_confidence=0.85)
    out1 = engine.process_event(ev)
    assert out1.profile_message is not None
    assert out1.profile_message.profile.events_seen == 1

    # Redelivering the exact same source_event_id must be ignored.
    out_dup = engine.process_event(ev)
    assert out_dup.profile_message is None
    assert out_dup.action_message is None
    assert len(engine.get_session("s1").labelled_events) == 1


def test_unknown_goal_never_triggers_adaptation_even_with_high_rule_confidence(
    monkeypatch,
):
    _fail_ollama(monkeypatch)
    engine = BrainEngine()
    for i in range(4):
        out = engine.process_event(
            _labelled_event(
                source_event_id=f"auth-{i}",
                source_type="ssh_auth_attempt",
                text="login attempt as admin",
                technique_id="T1110.001",
                goal_hint="unknown",
                rule_confidence=0.40,
                rules=["AUTH-FAILED"],
            )
        )
    assert (
        out.profile_message is None
        or out.profile_message.profile.goal.value == "unknown"
    )
    session = engine.get_session("s1")
    assert session is not None
    assert session.current_profile["goal"] == "unknown"
    assert session.current_profile["confidence"] >= 0.6
    assert session.actions_taken == []


def test_rule_only_profile_fallback_when_llm_is_stopped(monkeypatch):
    _fail_ollama(monkeypatch)
    engine = BrainEngine()
    out = None
    for i in range(3):
        out = engine.process_event(
            _labelled_event(source_event_id=f"c-{i}", rule_confidence=0.5)
        )
    assert out is not None
    assert isinstance(out.profile_message, ProfileMessage)
    assert out.profile_message.profile.goal.value == "credential_hunting"
    assert out.profile_message.profile.events_seen == 3
    assert out.profile_message.profile.confidence == 0.875
    # With LLM down, propose_action safely returns no action.
    assert out.action_message is None


def test_honeytoken_used_triggers_immediate_profile_and_flag_action(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "message": {
                    "content": json.dumps(
                        {
                            "action": "flag_for_soc",
                            "severity": "high",
                            "rationale": "Planted honeytoken was triggered.",
                        }
                    )
                }
            },
        )

    transport = httpx.MockTransport(handler)
    orig_post = llm._http_post_json
    monkeypatch.setattr(
        llm,
        "_http_post_json",
        lambda url, payload, **kw: orig_post(
            url, payload, **{**kw, "transport": transport}
        ),
    )
    monkeypatch.setenv("LLM_PROVIDER", "ollama")

    engine = BrainEngine()
    out = engine.process_event(
        Event(
            door=Door.WEB,
            type=EventType.HONEYTOKEN_USED,
            session_id="s1",
            identity_id="id1",
            payload={"token_id": "tok-1", "source": "callback", "src_ip": "1.2.3.4"},
        )
    )
    assert out.profile_message is not None
    assert out.action_message is not None
    assert out.action_message.proposal.action.value == "flag_for_soc"
    assert out.action_message.proposal.severity.value == "high"


def test_unlabelled_reasoning_is_capped_per_session():
    engine = BrainEngine(max_unlabelled_reasoning=2)
    outs = [
        engine.process_event(
            _labelled_event(
                source_event_id=f"u-{i}",
                text=f"custom_cmd_{i}",
                labelled=False,
                technique_id=None,
                goal_hint="unknown",
                rule_confidence=0.0,
                rules=[],
            )
        )
        for i in range(4)
    ]
    assert outs[0].unlabelled_reasoning is not None
    assert outs[1].unlabelled_reasoning is not None
    assert outs[2].unlabelled_reasoning is None
    assert outs[3].unlabelled_reasoning is None


def test_session_ended_evicts_state_and_max_sessions_is_bounded():
    engine = BrainEngine(max_active_sessions=2)
    for sid in ("s1", "s2", "s3"):
        engine.process_event(
            Event(
                door=Door.SSH,
                type=EventType.SESSION_STARTED,
                session_id=sid,
                identity_id=f"id-{sid}",
                payload={"username": "admin", "credential_kind": "generated"},
            )
        )
    assert engine.active_session_count == 2
    assert engine.get_session("s1") is None
    assert engine.get_session("s2").login_user == "admin"
    assert engine.get_session("s2").generated_cred_used is True

    engine.process_event(
        Event(
            door=Door.SSH,
            type=EventType.SESSION_ENDED,
            session_id="s2",
            identity_id="id-s2",
            payload={"reason": "idle_timeout", "duration_s": 60},
        )
    )
    assert engine.get_session("s2") is None
    assert engine.active_session_count == 1


def test_malformed_rule_confidence_does_not_crash_engine():
    engine = BrainEngine()
    ev = _labelled_event(source_event_id="bad-conf", rule_confidence=0.0)
    ev.payload["rule_confidence"] = None
    out = engine.process_event(ev)
    assert out.profile_message is None
    assert engine.active_session_count == 1


def test_honeytoken_planted_resolves_callback_without_ids_and_dedups(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "message": {
                    "content": json.dumps(
                        {
                            "action": "flag_for_soc",
                            "severity": "high",
                            "rationale": "Callback token triggered.",
                        }
                    )
                }
            },
        )

    transport = httpx.MockTransport(handler)
    orig_post = llm._http_post_json
    monkeypatch.setattr(
        llm,
        "_http_post_json",
        lambda url, payload, **kw: orig_post(
            url, payload, **{**kw, "transport": transport}
        ),
    )
    monkeypatch.setenv("LLM_PROVIDER", "ollama")

    engine = BrainEngine()
    engine.process_event(
        Event(
            door=Door.INTERNAL,
            type=EventType.HONEYTOKEN_PLANTED,
            session_id="s-cb",
            identity_id="id-cb",
            payload={"token_id": "ht-abc123", "kind": "callback_url", "path": "/opt/a"},
        )
    )

    # Unknown scanner token is ignored.
    unknown_out = engine.process_event(
        Event(
            door=Door.WEB,
            type=EventType.HONEYTOKEN_USED,
            session_id=None,
            identity_id=None,
            payload={
                "token_id": "ht-unknown",
                "source": "callback",
                "src_ip": "9.9.9.9",
            },
        )
    )
    assert unknown_out.action_message is None
    assert engine.active_session_count == 0

    # Real callback arrives with session_id=None and identity_id=None.
    cb_event = Event(
        event_id="cb-evt-1",
        door=Door.WEB,
        type=EventType.HONEYTOKEN_USED,
        session_id=None,
        identity_id=None,
        payload={"token_id": "ht-abc123", "source": "callback", "src_ip": "1.2.3.4"},
    )
    out = engine.process_event(cb_event)
    assert out.profile_message is not None
    assert out.profile_message.session_id == "s-cb"
    assert out.profile_message.identity_id == "id-cb"
    assert out.action_message is not None
    assert out.action_message.proposal.action.value == "flag_for_soc"

    # Redelivered callback with same event_id is ignored.
    dup_out = engine.process_event(cb_event)
    assert dup_out.profile_message is None
    assert dup_out.action_message is None


def test_unlabelled_guesses_feed_profile_update_context(monkeypatch):
    seen_prompts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen_prompts.append(body["messages"][1]["content"])
        if len(seen_prompts) == 1:
            return httpx.Response(
                200,
                json={
                    "message": {
                        "content": json.dumps(
                            {
                                "technique_id": "T1083",
                                "goal_hint": "reconnaissance",
                                "confidence": 0.6,
                            }
                        )
                    }
                },
            )
        return httpx.Response(
            200,
            json={
                "message": {
                    "content": json.dumps(
                        {
                            "actor_type": "human",
                            "goal": "credential_hunting",
                            "target_keywords": ["aws"],
                            "skill_level": "medium",
                            "domain": "network",
                            "environment": "linux_server",
                            "confidence": 0.8,
                        }
                    )
                }
            },
        )

    transport = httpx.MockTransport(handler)
    orig_post = llm._http_post_json
    monkeypatch.setattr(
        llm,
        "_http_post_json",
        lambda url, payload, **kw: orig_post(
            url, payload, **{**kw, "transport": transport}
        ),
    )
    monkeypatch.setenv("LLM_PROVIDER", "ollama")

    engine = BrainEngine()
    engine.process_event(
        _labelled_event(
            source_event_id="u1",
            text="weird_recon_cmd",
            labelled=False,
            technique_id=None,
            goal_hint="unknown",
            rule_confidence=0.0,
            rules=[],
        )
    )
    engine.process_event(_labelled_event(source_event_id="l1", rule_confidence=0.85))
    assert any('"unlabelled_guesses"' in p for p in seen_prompts)


def test_action_cooldown_respected_when_llm_down_and_for_non_flag_honeytoken(
    monkeypatch,
):
    from brain import tasks as brain_tasks

    calls: list[str] = []
    orig_propose = brain_tasks.run_propose_action

    def spy_propose(*args, **kwargs):
        calls.append("propose")
        return orig_propose(*args, **kwargs)

    monkeypatch.setattr("brain.state.run_propose_action", spy_propose)
    _fail_ollama(monkeypatch)
    engine = BrainEngine(action_cooldown_events=2)
    for i in range(6):
        engine.process_event(
            _labelled_event(source_event_id=f"ev-{i}", rule_confidence=0.85)
        )
    # Fired at event 1, then cooled down for 2 events (3, 5).
    assert len(calls) == 3

    # Honeytoken bypass runs once even if the action wasn't flag_for_soc.
    calls.clear()
    monkeypatch.setenv("LLM_PROVIDER", "stub")
    engine.process_event(
        Event(
            event_id="ht-evt-2",
            door=Door.WEB,
            type=EventType.HONEYTOKEN_USED,
            session_id="s1",
            identity_id="id1",
            payload={"token_id": "tok-x", "source": "callback", "src_ip": "1.2.3.4"},
        )
    )
    assert len(calls) == 1
    engine.process_event(
        _labelled_event(source_event_id="after-ht", rule_confidence=0.85)
    )
    assert len(calls) == 1  # cooldown active


def test_labelled_events_and_seen_ids_are_bounded():
    engine = BrainEngine(max_events_per_session=3, max_seen_ids_per_session=4)
    for i in range(6):
        engine.process_event(
            _labelled_event(source_event_id=f"id-{i}", rule_confidence=0.2)
        )
    session = engine.get_session("s1")
    assert session is not None
    assert len(session.labelled_events) == 3
    assert session.total_labelled_events == 6
    assert len(session.seen_source_ids) == 4


def test_blank_unlabelled_events_do_not_consume_reasoning_budget():
    engine = BrainEngine(max_unlabelled_reasoning=2)
    blank = engine.process_event(
        _labelled_event(
            source_event_id="blank-1",
            text="   \n",
            labelled=False,
            technique_id=None,
            goal_hint="unknown",
            rule_confidence=0.0,
            rules=[],
        )
    )
    assert blank.unlabelled_reasoning is None
    assert engine.get_session("s1").reasoned_unlabelled_count == 0

    non_blank = engine.process_event(
        _labelled_event(
            source_event_id="cmd-1",
            text="weird_binary --flag",
            labelled=False,
            technique_id=None,
            goal_hint="unknown",
            rule_confidence=0.0,
            rules=[],
        )
    )
    assert non_blank.unlabelled_reasoning is not None
    assert engine.get_session("s1").reasoned_unlabelled_count == 1


def test_honeytoken_used_after_session_ended_preserves_last_profile_without_overwriting(
    monkeypatch,
):
    seen_prompts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        user_msg = body["messages"][1]["content"]
        seen_prompts.append(user_msg)
        if "action" in json.dumps(body.get("format", {})):
            return httpx.Response(
                200,
                json={
                    "message": {
                        "content": json.dumps(
                            {
                                "action": "flag_for_soc",
                                "severity": "high",
                                "rationale": "Stolen key used after disconnect.",
                            }
                        )
                    }
                },
            )
        return httpx.Response(
            200,
            json={
                "message": {
                    "content": json.dumps(
                        {
                            "actor_type": "human",
                            "goal": "credential_hunting",
                            "target_keywords": ["aws"],
                            "skill_level": "medium",
                            "domain": "network",
                            "environment": "linux_server",
                            "confidence": 0.85,
                        }
                    )
                }
            },
        )

    transport = httpx.MockTransport(handler)
    orig_post = llm._http_post_json
    monkeypatch.setattr(
        llm,
        "_http_post_json",
        lambda url, payload, **kw: orig_post(
            url, payload, **{**kw, "transport": transport}
        ),
    )
    monkeypatch.setenv("LLM_PROVIDER", "ollama")

    engine = BrainEngine()
    engine.process_event(
        Event(
            door=Door.SSH,
            type=EventType.SESSION_STARTED,
            session_id="s1",
            identity_id="id1",
            payload={"username": "deploy", "credential_kind": "generated"},
        )
    )
    for i in range(3):
        engine.process_event(
            _labelled_event(
                source_event_id=f"c-{i}",
                rule_confidence=0.2,
            )
        )
    engine.process_event(
        Event(
            door=Door.INTERNAL,
            type=EventType.HONEYTOKEN_PLANTED,
            session_id="s1",
            identity_id="id1",
            payload={"token_id": "tok-post-1", "kind": "aws_key", "path": "/opt/k"},
        )
    )
    engine.process_event(
        Event(
            door=Door.SSH,
            type=EventType.SESSION_ENDED,
            session_id="s1",
            identity_id="id1",
            payload={"reason": "client_disconnect", "duration_s": 120},
        )
    )
    assert engine.get_session("s1") is None

    seen_prompts.clear()
    out = engine.process_event(
        Event(
            event_id="cb-after-end-1",
            door=Door.WEB,
            type=EventType.HONEYTOKEN_USED,
            session_id=None,
            identity_id=None,
            payload={
                "token_id": "tok-post-1",
                "source": "callback",
                "src_ip": "1.2.3.4",
            },
        )
    )
    assert out.profile_message is None
    assert out.action_message is not None
    assert out.action_message.proposal.action.value == "flag_for_soc"
    assert len(seen_prompts) == 1
    assert '"credential_hunting"' in seen_prompts[0]
    assert '"goal": "unknown"' not in seen_prompts[0]

    # A second callback after already flagging must not re-flag even after eviction.
    engine.process_event(
        Event(
            door=Door.SSH,
            type=EventType.SESSION_ENDED,
            session_id="s1",
            identity_id="id1",
            payload={"reason": "client_disconnect", "duration_s": 120},
        )
    )
    out_repeat = engine.process_event(
        Event(
            event_id="cb-after-end-1b",
            door=Door.WEB,
            type=EventType.HONEYTOKEN_USED,
            session_id=None,
            identity_id=None,
            payload={
                "token_id": "tok-post-1",
                "source": "callback",
                "src_ip": "1.2.3.4",
            },
        )
    )
    assert out_repeat.profile_message is None
    assert out_repeat.action_message is None

    # Same flow when Ollama is down: does not emit an empty unknown profile.
    llm.reset_runtime_state()
    _fail_ollama(monkeypatch)
    engine_down = BrainEngine()
    engine_down.process_event(
        Event(
            door=Door.SSH,
            type=EventType.SESSION_STARTED,
            session_id="s2",
            identity_id="id2",
            payload={"username": "deploy", "credential_kind": "generated"},
        )
    )
    for i in range(3):
        engine_down.process_event(
            _labelled_event(
                session_id="s2",
                identity_id="id2",
                source_event_id=f"d-{i}",
                rule_confidence=0.5,
            )
        )
    engine_down.process_event(
        Event(
            door=Door.INTERNAL,
            type=EventType.HONEYTOKEN_PLANTED,
            session_id="s2",
            identity_id="id2",
            payload={"token_id": "tok-post-2", "kind": "aws_key", "path": "/opt/k"},
        )
    )
    engine_down.process_event(
        Event(
            door=Door.SSH,
            type=EventType.SESSION_ENDED,
            session_id="s2",
            identity_id="id2",
            payload={"reason": "client_disconnect", "duration_s": 120},
        )
    )
    out_down = engine_down.process_event(
        Event(
            event_id="cb-after-end-2",
            door=Door.WEB,
            type=EventType.HONEYTOKEN_USED,
            session_id=None,
            identity_id=None,
            payload={
                "token_id": "tok-post-2",
                "source": "callback",
                "src_ip": "1.2.3.4",
            },
        )
    )
    assert out_down.profile_message is None
    assert out_down.action_message is None
