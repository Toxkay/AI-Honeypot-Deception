"""Pure per-session Brain state machine (no Redis or HTTP dependency).

Tracks labelled/unlabelled events per session, triggers profiling at 3-5
labelled events (or early on high rule confidence), and proposes actions once
confidence >= 0.6 on a known goal (or immediately on honeytoken use).
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

from brain.confidence import rule_confidence
from brain.contracts import (
    ActionMessage,
    ActionType,
    Goal,
    ProfileMessage,
)
from brain.fallbacks import ALLOWED_LOGIN_USERS
from brain.tasks import (
    GOAL_PRIORITY,
    build_rule_only_profile,
    run_profile_update,
    run_propose_action,
    run_reason_unlabelled,
)
from common.events import Door, Event, EventType

DEFAULT_MIN_EVENTS_FOR_PROFILE = 3
DEFAULT_EARLY_RULE_CONFIDENCE = 0.80
DEFAULT_REPROFILE_INTERVAL = 2
DEFAULT_ADAPT_CONFIDENCE = 0.60
DEFAULT_ACTION_COOLDOWN_EVENTS = 2
DEFAULT_MAX_ACTIONS_PER_SESSION = 6
DEFAULT_MAX_UNLABELLED_REASONING = 5
DEFAULT_MAX_ACTIVE_SESSIONS = 256


@dataclass
class SessionState:
    """In-memory state tracked for one active attacker session."""

    session_id: str
    identity_id: str
    login_user: str = "deploy"
    doors_seen: set[str] = field(default_factory=set)
    likely_bot: bool = False
    generated_cred_used: bool = False
    honeytoken_triggered: bool = False
    flagged_for_soc: bool = False
    labelled_events: list[dict[str, Any]] = field(default_factory=list)
    unlabelled_events: list[dict[str, Any]] = field(default_factory=list)
    seen_source_ids: set[str] = field(default_factory=set)
    reasoned_unlabelled_count: int = 0
    current_profile: dict[str, Any] | None = None
    last_profiled_count: int = 0
    actions_taken: list[dict[str, Any]] = field(default_factory=list)
    last_action_count: int = 0
    honeytoken_events: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class BrainOutputs:
    """Messages produced by BrainEngine for one incoming event."""

    profile_message: ProfileMessage | None = None
    action_message: ActionMessage | None = None
    unlabelled_reasoning: dict[str, Any] | None = None


def _max_known_rule_confidence(labelled_events: list[dict[str, Any]]) -> float:
    pairs = [
        (
            str(ev.get("goal_hint") or Goal.UNKNOWN.value),
            float(ev.get("rule_confidence", 0.0)),
        )
        for ev in labelled_events
    ]
    best = 0.0
    for goal in GOAL_PRIORITY:
        if goal == Goal.UNKNOWN:
            continue
        best = max(best, rule_confidence(pairs, goal.value))
    return best


class BrainEngine:
    """Stateful event processor producing ProfileMessage and ActionMessage."""

    def __init__(
        self,
        *,
        min_events_for_profile: int = DEFAULT_MIN_EVENTS_FOR_PROFILE,
        early_rule_confidence: float = DEFAULT_EARLY_RULE_CONFIDENCE,
        reprofile_interval: int = DEFAULT_REPROFILE_INTERVAL,
        adapt_confidence: float = DEFAULT_ADAPT_CONFIDENCE,
        action_cooldown_events: int = DEFAULT_ACTION_COOLDOWN_EVENTS,
        max_actions_per_session: int = DEFAULT_MAX_ACTIONS_PER_SESSION,
        max_unlabelled_reasoning: int = DEFAULT_MAX_UNLABELLED_REASONING,
        max_active_sessions: int = DEFAULT_MAX_ACTIVE_SESSIONS,
    ) -> None:
        self.min_events_for_profile = min_events_for_profile
        self.early_rule_confidence = early_rule_confidence
        self.reprofile_interval = reprofile_interval
        self.adapt_confidence = adapt_confidence
        self.action_cooldown_events = action_cooldown_events
        self.max_actions_per_session = max_actions_per_session
        self.max_unlabelled_reasoning = max_unlabelled_reasoning
        self.max_active_sessions = max_active_sessions
        self._sessions: OrderedDict[str, SessionState] = OrderedDict()

    @property
    def active_session_count(self) -> int:
        return len(self._sessions)

    def get_session(self, session_id: str) -> SessionState | None:
        return self._sessions.get(session_id)

    def _get_or_create(self, session_id: str, identity_id: str) -> SessionState:
        state = self._sessions.get(session_id)
        if state is not None:
            self._sessions.move_to_end(session_id)
            return state
        state = SessionState(session_id=session_id, identity_id=identity_id)
        self._sessions[session_id] = state
        while len(self._sessions) > self.max_active_sessions:
            self._sessions.popitem(last=False)
        return state

    def _should_profile(self, state: SessionState) -> bool:
        count = len(state.labelled_events)
        if count == 0:
            return False
        if state.last_profiled_count == 0:
            if count >= self.min_events_for_profile:
                return True
            return _max_known_rule_confidence(state.labelled_events) >= (
                self.early_rule_confidence
            )
        return (count - state.last_profiled_count) >= self.reprofile_interval

    def _should_propose_action(self, state: SessionState) -> bool:
        if state.current_profile is None:
            return False
        if len(state.actions_taken) >= self.max_actions_per_session:
            return False
        if state.honeytoken_triggered and not state.flagged_for_soc:
            return True
        if state.current_profile.get("goal") == Goal.UNKNOWN.value:
            return False
        if float(state.current_profile.get("confidence", 0.0)) < self.adapt_confidence:
            return False
        if state.last_action_count == 0:
            return True
        return (
            len(state.labelled_events) - state.last_action_count
        ) >= self.action_cooldown_events

    def _run_action_step(self, state: SessionState) -> ActionMessage | None:
        if state.current_profile is None:
            return None
        res = run_propose_action(
            state.current_profile,
            recent_events=state.labelled_events,
            actions_taken=state.actions_taken,
            honeytoken_triggered=state.honeytoken_triggered,
            generated_cred_used=state.generated_cred_used,
            session_id=state.session_id,
            identity_id=state.identity_id,
        )
        if res.data is None:
            return None
        # Skip back-to-back duplicate (action, artifact_type) proposals.
        if state.actions_taken:
            prev = state.actions_taken[-1]
            if prev.get("action") == res.data.get("action") and prev.get(
                "artifact_type"
            ) == res.data.get("artifact_type"):
                return None

        state.actions_taken.append(res.data)
        state.last_action_count = len(state.labelled_events)
        if res.data.get("action") == ActionType.FLAG_FOR_SOC.value:
            state.flagged_for_soc = True
        return ActionMessage(
            session_id=state.session_id,
            identity_id=state.identity_id,
            proposal=res.data,
        )

    def process_event(self, event: Event) -> BrainOutputs:
        """Process one Event from the `events` stream and return any messages to emit."""
        # Skip pre-auth / unattributed events (no session or identity yet).
        if not event.session_id or not event.identity_id:
            return BrainOutputs()

        if event.type == EventType.SESSION_ENDED:
            self._sessions.pop(event.session_id, None)
            return BrainOutputs()

        state = self._get_or_create(event.session_id, event.identity_id)
        if event.door in (Door.SSH, Door.WEB):
            state.doors_seen.add(event.door.value)

        payload = event.payload
        if event.type == EventType.SESSION_STARTED:
            username = str(payload.get("username") or "")
            if username in ALLOWED_LOGIN_USERS:
                state.login_user = username
            if payload.get("likely_bot"):
                state.likely_bot = True
            if payload.get("credential_kind") == "generated":
                state.generated_cred_used = True
            return BrainOutputs()

        if event.type == EventType.GATE_DECISION:
            if (
                payload.get("decision") == "allow"
                and payload.get("credential_kind") == "generated"
            ):
                state.generated_cred_used = True
            return BrainOutputs()

        if event.type == EventType.HONEYTOKEN_USED:
            state.honeytoken_triggered = True
            state.honeytoken_events.append(dict(payload))
            profile_msg: ProfileMessage | None = None
            if state.current_profile is None:
                state.current_profile = build_rule_only_profile(
                    state.labelled_events,
                    doors_seen=state.doors_seen,
                    likely_bot=state.likely_bot,
                )
                profile_msg = ProfileMessage(
                    session_id=state.session_id,
                    identity_id=state.identity_id,
                    profile=state.current_profile,
                )
            action_msg = (
                self._run_action_step(state)
                if self._should_propose_action(state)
                else None
            )
            return BrainOutputs(
                profile_message=profile_msg,
                action_message=action_msg,
            )

        if event.type != EventType.EVENT_LABELLED:
            return BrainOutputs()

        # Deduplicate redelivered event_labelled messages by source_event_id.
        source_id = payload.get("source_event_id")
        if source_id is not None:
            sid = str(source_id)
            if sid in state.seen_source_ids:
                return BrainOutputs()
            state.seen_source_ids.add(sid)

        source_type = str(payload.get("source_type") or "").lower()
        if source_type.startswith("ssh"):
            state.doors_seen.add("ssh")
        elif source_type.startswith("web"):
            state.doors_seen.add("web")

        if not payload.get("labelled", False):
            state.unlabelled_events.append(dict(payload))
            if state.reasoned_unlabelled_count < self.max_unlabelled_reasoning:
                state.reasoned_unlabelled_count += 1
                res = run_reason_unlabelled(
                    payload,
                    session_id=state.session_id,
                    identity_id=state.identity_id,
                )
                return BrainOutputs(unlabelled_reasoning=res.data)
            return BrainOutputs()

        state.labelled_events.append(dict(payload))

        profile_msg = None
        if self._should_profile(state):
            prof_res = run_profile_update(
                state.labelled_events,
                doors_seen=state.doors_seen,
                likely_bot=state.likely_bot,
                session_id=state.session_id,
                identity_id=state.identity_id,
            )
            if prof_res.data is not None:
                state.current_profile = prof_res.data
                state.last_profiled_count = len(state.labelled_events)
                profile_msg = ProfileMessage(
                    session_id=state.session_id,
                    identity_id=state.identity_id,
                    profile=prof_res.data,
                )

        action_msg = (
            self._run_action_step(state) if self._should_propose_action(state) else None
        )
        return BrainOutputs(profile_message=profile_msg, action_message=action_msg)
