"""Pure per-identity Brain state machine (no Redis or HTTP dependency).

Tracks labelled/unlabelled events and honeytokens per identity across doors,
triggers profiling at 3-5 labelled events (or early on high rule confidence),
and proposes actions once confidence >= 0.6 on a known goal (or immediately on
honeytoken use).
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
    goal_confidence_pairs,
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
DEFAULT_MAX_EVENTS_PER_SESSION = 200
DEFAULT_MAX_SEEN_IDS_PER_SESSION = 2000
DEFAULT_MAX_TRACKED_TOKENS = 1024


@dataclass
class SessionState:
    """In-memory state tracked for one active attacker identity across doors."""

    identity_id: str
    session_id: str | None = None
    active_sessions: set[str] = field(default_factory=set)
    login_user: str = "deploy"
    doors_seen: set[str] = field(default_factory=set)
    likely_bot: bool = False
    generated_cred_used: bool = False
    honeytoken_triggered: bool = False
    honeytoken_action_pending: bool = False
    flagged_for_soc: bool = False
    labelled_events: list[dict[str, Any]] = field(default_factory=list)
    total_labelled_events: int = 0
    seen_source_ids: OrderedDict[str, None] = field(default_factory=OrderedDict)
    unlabelled_guesses: list[dict[str, Any]] = field(default_factory=list)
    reasoned_unlabelled_count: int = 0
    current_profile: dict[str, Any] | None = None
    last_profiled_count: int = 0
    actions_taken: list[dict[str, Any]] = field(default_factory=list)
    last_action_count: int = 0
    last_action_attempt_count: int = -1


@dataclass(frozen=True)
class BrainOutputs:
    """Messages produced by BrainEngine for one incoming event."""

    profile_message: ProfileMessage | None = None
    action_message: ActionMessage | None = None
    unlabelled_reasoning: dict[str, Any] | None = None


def _max_known_rule_confidence(labelled_events: list[dict[str, Any]]) -> float:
    pairs = goal_confidence_pairs(labelled_events)
    best = 0.0
    for goal in GOAL_PRIORITY:
        if goal == Goal.UNKNOWN:
            continue
        best = max(best, rule_confidence(pairs, goal.value))
    return best


def _bounded_remember(
    store: OrderedDict[str, Any], key: str, value: Any, cap: int
) -> None:
    store[key] = value
    store.move_to_end(key)
    while len(store) > cap:
        store.popitem(last=False)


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
        max_events_per_session: int = DEFAULT_MAX_EVENTS_PER_SESSION,
        max_seen_ids_per_session: int = DEFAULT_MAX_SEEN_IDS_PER_SESSION,
        max_tracked_tokens: int = DEFAULT_MAX_TRACKED_TOKENS,
    ) -> None:
        self.min_events_for_profile = min_events_for_profile
        self.early_rule_confidence = early_rule_confidence
        self.reprofile_interval = reprofile_interval
        self.adapt_confidence = adapt_confidence
        self.action_cooldown_events = action_cooldown_events
        self.max_actions_per_session = max_actions_per_session
        self.max_unlabelled_reasoning = max_unlabelled_reasoning
        self.max_active_sessions = max_active_sessions
        self.max_events_per_session = max_events_per_session
        self.max_seen_ids_per_session = max_seen_ids_per_session
        self.max_tracked_tokens = max_tracked_tokens
        self._identities: OrderedDict[str, SessionState] = OrderedDict()
        self._session_to_identity: dict[str, str] = {}
        self._tokens: OrderedDict[str, tuple[str | None, str]] = OrderedDict()
        self._seen_honeytoken_events: OrderedDict[str, None] = OrderedDict()
        self._ended_profiles: OrderedDict[str, dict[str, Any]] = OrderedDict()

    @property
    def active_session_count(self) -> int:
        return len(self._identities)

    def get_session(self, session_id: str) -> SessionState | None:
        ident = self._session_to_identity.get(session_id)
        if ident is None:
            return None
        return self._identities.get(ident)

    def _get_or_create(
        self, identity_id: str, session_id: str | None = None
    ) -> SessionState:
        state = self._identities.get(identity_id)
        if state is None:
            state = SessionState(identity_id=identity_id, session_id=session_id)
            self._identities[identity_id] = state
            while len(self._identities) > self.max_active_sessions:
                _, oldest = self._identities.popitem(last=False)
                for sid in oldest.active_sessions:
                    self._session_to_identity.pop(sid, None)
        else:
            self._identities.move_to_end(identity_id)
        if session_id:
            state.active_sessions.add(session_id)
            state.session_id = session_id
            self._session_to_identity[session_id] = identity_id
        return state

    def _should_profile(self, state: SessionState) -> bool:
        count = state.total_labelled_events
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
        if state.honeytoken_action_pending and not state.flagged_for_soc:
            return True
        if state.current_profile.get("goal") == Goal.UNKNOWN.value:
            return False
        if float(state.current_profile.get("confidence", 0.0)) < self.adapt_confidence:
            return False
        if state.last_action_attempt_count < 0:
            return True
        return (
            state.total_labelled_events - state.last_action_attempt_count
        ) >= self.action_cooldown_events

    def _run_action_step(self, state: SessionState) -> ActionMessage | None:
        if state.current_profile is None or state.session_id is None:
            return None
        state.last_action_attempt_count = state.total_labelled_events
        state.honeytoken_action_pending = False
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
        state.last_action_count = state.total_labelled_events
        if res.data.get("action") == ActionType.FLAG_FOR_SOC.value:
            state.flagged_for_soc = True
        return ActionMessage(
            session_id=state.session_id,
            identity_id=state.identity_id,
            proposal=res.data,
        )

    def process_event(self, event: Event) -> BrainOutputs:
        """Process one Event from the `events` stream and return any messages to emit."""
        payload = event.payload

        if event.type == EventType.HONEYTOKEN_PLANTED:
            token_id = str(payload.get("token_id") or "")
            if event.identity_id and token_id:
                _bounded_remember(
                    self._tokens,
                    token_id,
                    (event.session_id, event.identity_id),
                    self.max_tracked_tokens,
                )
            return BrainOutputs()

        if event.type == EventType.HONEYTOKEN_USED:
            if event.event_id in self._seen_honeytoken_events:
                return BrainOutputs()
            _bounded_remember(
                self._seen_honeytoken_events,
                event.event_id,
                None,
                self.max_tracked_tokens,
            )
            session_id = event.session_id
            identity_id = event.identity_id
            if not identity_id:
                token_id = str(payload.get("token_id") or "")
                mapped = self._tokens.get(token_id)
                if mapped is None:
                    return BrainOutputs()
                tok_sid, tok_ident = mapped
                session_id = session_id or tok_sid
                identity_id = tok_ident

            state = self._get_or_create(identity_id, session_id)
            if state.current_profile is None:
                ended = self._ended_profiles.get(identity_id)
                if ended is not None:
                    state.current_profile = dict(ended["profile"])
                    state.doors_seen.update(ended["doors_seen"])
                    state.login_user = ended["login_user"]
                    state.flagged_for_soc = bool(ended["flagged_for_soc"])
                    # Treat the restored ended session as already attempted so only
                    # unflagged honeytoken bypasses trigger a post-session action.
                    state.last_action_attempt_count = 0
            if event.door in (Door.SSH, Door.WEB):
                state.doors_seen.add(event.door.value)
            state.honeytoken_triggered = True
            if not state.flagged_for_soc:
                state.honeytoken_action_pending = True
            if state.session_id is None:
                return BrainOutputs()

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
            if state.flagged_for_soc and identity_id in self._ended_profiles:
                self._ended_profiles[identity_id]["flagged_for_soc"] = True
            return BrainOutputs(
                profile_message=profile_msg,
                action_message=action_msg,
            )

        # Skip pre-auth / unattributed events without an identity.
        if not event.identity_id:
            return BrainOutputs()

        if event.type == EventType.SESSION_ENDED:
            if event.session_id:
                self._session_to_identity.pop(event.session_id, None)
                state = self._identities.get(event.identity_id)
                if state is not None:
                    state.active_sessions.discard(event.session_id)
                    if not state.active_sessions:
                        if state.current_profile is not None:
                            _bounded_remember(
                                self._ended_profiles,
                                event.identity_id,
                                {
                                    "profile": dict(state.current_profile),
                                    "doors_seen": set(state.doors_seen),
                                    "login_user": state.login_user,
                                    "flagged_for_soc": state.flagged_for_soc,
                                },
                                self.max_tracked_tokens,
                            )
                        self._identities.pop(event.identity_id, None)
                    elif state.session_id == event.session_id:
                        state.session_id = next(iter(state.active_sessions))
            return BrainOutputs()

        if event.type != EventType.EVENT_LABELLED and not event.session_id:
            return BrainOutputs()

        state = self._get_or_create(event.identity_id, event.session_id)
        if event.door in (Door.SSH, Door.WEB):
            state.doors_seen.add(event.door.value)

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

        if event.type != EventType.EVENT_LABELLED:
            return BrainOutputs()

        # Deduplicate redelivered event_labelled messages by source_event_id.
        source_id = payload.get("source_event_id")
        if source_id is not None:
            sid = str(source_id)
            if sid in state.seen_source_ids:
                return BrainOutputs()
            _bounded_remember(
                state.seen_source_ids, sid, None, self.max_seen_ids_per_session
            )

        source_type = str(payload.get("source_type") or "").lower()
        if source_type.startswith("ssh"):
            state.doors_seen.add("ssh")
        elif source_type.startswith("web"):
            state.doors_seen.add("web")

        if not payload.get("labelled", False):
            if not str(payload.get("text") or "").strip():
                return BrainOutputs()
            if state.reasoned_unlabelled_count < self.max_unlabelled_reasoning:
                state.reasoned_unlabelled_count += 1
                res = run_reason_unlabelled(
                    payload,
                    session_id=state.session_id,
                    identity_id=state.identity_id,
                )
                if (
                    not res.used_fallback
                    and res.data is not None
                    and res.data.get("goal_hint") != Goal.UNKNOWN.value
                ):
                    state.unlabelled_guesses.append(
                        {
                            "source_type": source_type or None,
                            "technique_id": res.data.get("technique_id"),
                            "goal_hint": res.data.get("goal_hint"),
                            "confidence": res.data.get("confidence"),
                        }
                    )
                return BrainOutputs(unlabelled_reasoning=res.data)
            return BrainOutputs()

        state.labelled_events.append(dict(payload))
        if len(state.labelled_events) > self.max_events_per_session:
            del state.labelled_events[
                : len(state.labelled_events) - self.max_events_per_session
            ]
        state.total_labelled_events += 1

        # Buffer pre-session identity events (e.g. GET /.env) until a session exists.
        if state.session_id is None:
            return BrainOutputs()

        profile_msg = None
        if self._should_profile(state):
            prof_context = (
                {"unlabelled_guesses": list(state.unlabelled_guesses)}
                if state.unlabelled_guesses
                else None
            )
            prof_res = run_profile_update(
                state.labelled_events,
                doors_seen=state.doors_seen,
                likely_bot=state.likely_bot,
                context=prof_context,
                session_id=state.session_id,
                identity_id=state.identity_id,
            )
            if prof_res.data is not None:
                state.current_profile = prof_res.data
                state.last_profiled_count = state.total_labelled_events
                profile_msg = ProfileMessage(
                    session_id=state.session_id,
                    identity_id=state.identity_id,
                    profile=prof_res.data,
                )

        action_msg = (
            self._run_action_step(state) if self._should_propose_action(state) else None
        )
        return BrainOutputs(profile_message=profile_msg, action_message=action_msg)
