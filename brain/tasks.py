"""High-level orchestrators and deterministic fallbacks for all five Brain tasks.

Each `run_*` function builds an injection-safe prompt (`brain/prompting.py`),
calls `brain.llm.generate()`, applies deterministic contract & hygiene checks
(`brain/validation.py`), and degrades cleanly to a task-specific fallback if
the model is down, slow, or returns invalid/unsafe output:

- `profile_update`    -> rule-only AttackerProfile from labelled events
- `propose_action`    -> None (no action)
- `generate_artifact` -> collision-safe static artifact from fallback_artifacts.json
- `reason_unlabelled` -> safe unknown UnlabelledReasoning
- `soc_summary`       -> deterministic plain-English template SocSummary
"""

from __future__ import annotations

import logging
import posixpath
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from brain import llm
from brain.confidence import rule_confidence
from brain.contracts import (
    SCHEMA_VERSION,
    ActionType,
    ActorType,
    ArtifactType,
    AttackerProfile,
    Domain,
    GeneratedArtifact,
    Goal,
    HoneytokenKind,
    ProposedAction,
    Severity,
    SkillLevel,
    SocSummary,
    UnlabelledReasoning,
)
from brain.fallbacks import (
    ACTIVE_FILE_ARTIFACT_TYPE_SET,
    ALLOWED_LOGIN_USERS,
    HONEYTOKEN_FALLBACK_KINDS,
    get_fallback_artifact,
)
from brain.prompting import (
    LLM_OUTPUT_SCHEMAS,
    apply_deterministic_action_fields,
    apply_deterministic_artifact_fields,
    apply_deterministic_profile_fields,
    apply_deterministic_soc_summary_fields,
    apply_deterministic_unlabelled_fields,
    build_generate_artifact_prompt,
    build_prompt,
)
from brain.validation import (
    default_environment,
    path_conflicts,
    sanitize_environment,
    sanitize_target_keywords,
    validate_artifact_hygiene,
)

log = logging.getLogger("brain.tasks")

# Matches observability/rules.py GOAL_PRIORITY for deterministic tie-breaking.
GOAL_PRIORITY: tuple[Goal, ...] = (
    Goal.CREDENTIAL_HUNTING,
    Goal.DATA_THEFT,
    Goal.RECONNAISSANCE,
    Goal.UNKNOWN,
)

# Allowlisted keyword mapping from D's MITRE rule IDs (never raw attacker text).
_RULE_KEYWORDS: dict[str, str] = {
    "SSH-CRED-AWS": "aws",
    "SSH-CRED-ENV": ".env",
    "SSH-CRED-KEYS": ".ssh",
    "SSH-CRED-SHADOW": "shadow",
    "SSH-CRED-HISTORY": "history",
    "SSH-CRED-SEARCH": "credentials",
    "SSH-CRED-CONFIG": "config",
    "SSH-REC-USER": "users",
    "SSH-REC-SYSINFO": "sysinfo",
    "SSH-REC-ENVVARS": "env",
    "SSH-REC-FILES": "files",
    "SSH-REC-PROCESSES": "processes",
    "SSH-REC-NETCONF": "network",
    "SSH-REC-NETCONN": "network",
    "SSH-REC-ACCOUNTS": "accounts",
    "SSH-REC-SOFTWARE": "packages",
    "SSH-REC-SERVICES": "services",
    "SSH-DATA-DUMP": "database",
    "SSH-DATA-DBCLIENT": "database",
    "SSH-DATA-FILES": "exports",
    "SSH-DATA-ARCHIVE": "backups",
    "SSH-DATA-EXFIL": "exfiltration",
    "SSH-DATA-CREDUSE": "credentials",
    "SSH-TOOL-DOWNLOAD": "downloads",
    "WEB-CRED-ENV": ".env",
    "WEB-CRED-FILES": "config",
    "WEB-CRED-KEYS": ".ssh",
    "WEB-CRED-APIKEYS": "api_keys",
    "WEB-SQLI": "database",
    "WEB-TRAVERSAL": "files",
    "WEB-DATA-EXPORT": "exports",
    "WEB-DATA-RECORDS": "customers",
    "WEB-DATA-FILES": "backups",
    "WEB-REC-ADMIN": "admin",
    "AUTH-FAILED": "auth",
}


@dataclass(frozen=True)
class TaskResult:
    """Normalized return value from a Brain task orchestrator."""

    data: dict[str, Any] | None
    used_fallback: bool
    source: str
    error: str | None = None
    llm_result: dict[str, Any] | None = None


def _as_dict(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    return dict(value)


def _only_labelled(events: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return [ev for ev in events if ev.get("labelled", True)]


def goal_confidence_pairs(
    labelled_events: Sequence[Mapping[str, Any]],
) -> list[tuple[str, float]]:
    pairs: list[tuple[str, float]] = []
    for ev in labelled_events:
        hint = str(ev.get("goal_hint") or Goal.UNKNOWN.value)
        try:
            conf = float(ev.get("rule_confidence", 0.0))
        except (TypeError, ValueError):
            conf = 0.0
        pairs.append((hint, conf))
    return pairs


def _infer_domain(
    doors_seen: Iterable[str],
    events: Sequence[Mapping[str, Any]] = (),
) -> Domain:
    doors = {str(d).lower() for d in doors_seen if d}
    for ev in events:
        src = str(ev.get("source_type") or "").lower()
        if src.startswith("ssh"):
            doors.add("ssh")
        elif src.startswith("web"):
            doors.add("web")
    has_ssh = "ssh" in doors or "network" in doors
    has_web = "web" in doors
    if has_ssh and has_web:
        return Domain.BOTH
    if has_web:
        return Domain.WEB
    return Domain.NETWORK


def _keywords_from_rules(labelled_events: Sequence[Mapping[str, Any]]) -> list[str]:
    raw_keywords: list[str] = []
    for ev in labelled_events:
        rules = ev.get("rules") or ()
        for rule_id in rules:
            kw = _RULE_KEYWORDS.get(str(rule_id))
            if kw:
                raw_keywords.append(kw)
    return sanitize_target_keywords(raw_keywords)


def build_rule_only_profile(
    labelled_events: Sequence[Mapping[str, Any]],
    *,
    doors_seen: Iterable[str] = (),
    likely_bot: bool = False,
) -> dict[str, Any]:
    """Build a valid AttackerProfile purely from D's labelled events (LLM-down fallback)."""
    labelled = _only_labelled(labelled_events)
    pairs = goal_confidence_pairs(labelled)

    best_goal = Goal.UNKNOWN
    best_score = 0.0
    for goal in GOAL_PRIORITY:
        if goal == Goal.UNKNOWN:
            continue
        score = rule_confidence(pairs, goal.value)
        if score > best_score + 1e-9:
            best_goal = goal
            best_score = score

    if best_goal == Goal.UNKNOWN:
        best_score = rule_confidence(pairs, Goal.UNKNOWN.value)

    domain = _infer_domain(doors_seen, labelled)
    environment = default_environment(domain)
    actor_type = ActorType.BOT if likely_bot else ActorType.UNKNOWN

    profile = AttackerProfile(
        schema_version=SCHEMA_VERSION,
        actor_type=actor_type,
        goal=best_goal,
        target_keywords=_keywords_from_rules(labelled),
        skill_level=SkillLevel.UNKNOWN,
        domain=domain,
        environment=environment,
        confidence=best_score,
        events_seen=len(labelled),
    )
    return profile.model_dump(mode="json")


def run_profile_update(
    labelled_events: Sequence[Mapping[str, Any]],
    *,
    doors_seen: Iterable[str] = (),
    likely_bot: bool = False,
    context: Mapping[str, Any] | None = None,
    session_id: str | None = None,
    identity_id: str | None = None,
    scenario: str = "default",
) -> TaskResult:
    """Run profile_update through the LLM layer; fall back to a rule-only profile on failure."""
    labelled = _only_labelled(labelled_events)
    pairs = goal_confidence_pairs(labelled)
    events_seen = len(labelled)
    domain = _infer_domain(doors_seen, labelled)

    if not labelled_events and not context:
        return TaskResult(
            data=build_rule_only_profile(
                labelled, doors_seen=doors_seen, likely_bot=likely_bot
            ),
            used_fallback=True,
            source="rule_only",
            error="empty_input",
            llm_result=None,
        )
    has_text = any(str(ev.get("text") or "").strip() for ev in labelled_events)
    if events_seen == 0 and not has_text and not context:
        return TaskResult(
            data=build_rule_only_profile(
                labelled, doors_seen=doors_seen, likely_bot=likely_bot
            ),
            used_fallback=True,
            source="rule_only",
            error="empty_input",
            llm_result=None,
        )

    attacker_payload = [
        {
            "source_type": ev.get("source_type"),
            "technique_id": ev.get("technique_id"),
            "goal_hint": ev.get("goal_hint"),
            "rule_confidence": ev.get("rule_confidence"),
            "text": ev.get("text"),
        }
        for ev in labelled_events[-25:]
    ]
    prompt_context: dict[str, Any] = {
        "events_seen": events_seen,
        "domain_hint": domain.value,
        "likely_bot": bool(likely_bot),
    }
    if context:
        prompt_context.update(context)

    try:
        built = build_prompt(
            "profile_update",
            attacker_data=attacker_payload,
            context=prompt_context,
        )
        llm_res = llm.generate(
            "profile_update",
            built["user"],
            LLM_OUTPUT_SCHEMAS["profile_update"],
            scenario=scenario,
            prompt_version=built["prompt_version"],
            system_prompt=built["system"],
            session_id=session_id,
            identity_id=identity_id,
        )
    except Exception as exc:  # noqa: BLE001 - task orchestrators never raise
        return TaskResult(
            data=build_rule_only_profile(
                labelled, doors_seen=doors_seen, likely_bot=likely_bot
            ),
            used_fallback=True,
            source="rule_only",
            error=str(exc),
            llm_result=None,
        )

    if llm_res["status"] == "ok" and llm_res["data"] is not None:
        try:
            chosen_goal = str(llm_res["data"].get("goal") or Goal.UNKNOWN.value)
            rule_score = rule_confidence(pairs, chosen_goal)
            validated = apply_deterministic_profile_fields(
                llm_res["data"],
                events_seen=events_seen,
                rule_confidence=rule_score,
            )
            return TaskResult(
                data=validated,
                used_fallback=False,
                source=str(llm_res["source"]),
                error=None,
                llm_result=llm_res,
            )
        except Exception as exc:  # noqa: BLE001
            err = f"post_validation_error: {exc}"
    else:
        err = llm_res.get("error") or f"llm status={llm_res.get('status')}"

    return TaskResult(
        data=build_rule_only_profile(
            labelled, doors_seen=doors_seen, likely_bot=likely_bot
        ),
        used_fallback=True,
        source="rule_only",
        error=err,
        llm_result=llm_res,
    )


def run_propose_action(
    profile: AttackerProfile | Mapping[str, Any],
    *,
    recent_events: Sequence[Mapping[str, Any]] = (),
    actions_taken: Sequence[Mapping[str, Any]] = (),
    honeytoken_triggered: bool = False,
    generated_cred_used: bool = False,
    session_id: str | None = None,
    identity_id: str | None = None,
    scenario: str = "default",
) -> TaskResult:
    """Run propose_action; returns data=None (no action) if the LLM is unavailable or invalid."""
    prof = _as_dict(profile)
    trusted_context: dict[str, Any] = {
        "profile": {
            "actor_type": prof.get("actor_type"),
            "goal": prof.get("goal"),
            "skill_level": prof.get("skill_level"),
            "domain": prof.get("domain"),
            "confidence": prof.get("confidence"),
            "events_seen": prof.get("events_seen"),
        },
        "actions_taken": [
            {
                "action": a.get("action"),
                "artifact_type": a.get("artifact_type"),
            }
            for a in actions_taken[-10:]
        ],
        "honeytoken_triggered": bool(honeytoken_triggered),
        "generated_cred_used": bool(generated_cred_used),
    }
    untrusted_data = {
        "target_keywords": sanitize_target_keywords(prof.get("target_keywords") or []),
        "environment": sanitize_environment(
            prof.get("environment"),
            default=default_environment(prof.get("domain")),
        ),
        "recent_events": [
            {
                "source_type": ev.get("source_type"),
                "technique_id": ev.get("technique_id"),
                "goal_hint": ev.get("goal_hint"),
                "text": ev.get("text"),
            }
            for ev in recent_events[-10:]
        ],
    }

    try:
        built = build_prompt(
            "propose_action",
            attacker_data=untrusted_data,
            context=trusted_context,
        )
        llm_res = llm.generate(
            "propose_action",
            built["user"],
            LLM_OUTPUT_SCHEMAS["propose_action"],
            scenario=scenario,
            prompt_version=built["prompt_version"],
            system_prompt=built["system"],
            session_id=session_id,
            identity_id=identity_id,
        )
    except Exception as exc:  # noqa: BLE001
        return TaskResult(
            data=None,
            used_fallback=True,
            source="none",
            error=str(exc),
            llm_result=None,
        )

    if llm_res["status"] != "ok" or llm_res["data"] is None:
        return TaskResult(
            data=None,
            used_fallback=True,
            source="none",
            error=llm_res.get("error") or f"llm status={llm_res.get('status')}",
            llm_result=llm_res,
        )

    try:
        validated = apply_deterministic_action_fields(llm_res["data"])
    except Exception as exc:  # noqa: BLE001
        return TaskResult(
            data=None,
            used_fallback=True,
            source="none",
            error=f"post_validation_error: {exc}",
            llm_result=llm_res,
        )

    return TaskResult(
        data=validated,
        used_fallback=False,
        source=str(llm_res["source"]),
        error=None,
        llm_result=llm_res,
    )


def _resolve_non_colliding_path(
    target_path: str,
    existing_paths: set[str],
    frozen_paths: set[str],
) -> str | None:
    if not path_conflicts(
        target_path, existing_paths=existing_paths, frozen_paths=frozen_paths
    )[0]:
        return target_path

    directory, filename = posixpath.split(target_path)
    stem, ext = posixpath.splitext(filename)
    for base_dir in (directory, "/tmp", "/srv"):
        for idx in range(1, 50):
            candidate = f"{base_dir}/{stem}_{idx}{ext}"
            if not path_conflicts(
                candidate, existing_paths=existing_paths, frozen_paths=frozen_paths
            )[0]:
                return candidate
    return None


def _build_safe_fallback_artifact(
    artifact_type: ArtifactType,
    *,
    honeytoken_kind: HoneytokenKind | None,
    login_user: str,
    world_state_slice: Mapping[str, Any] | None,
    strict_honeytoken_kind: bool = False,
) -> dict[str, Any] | None:
    fb_hk = honeytoken_kind
    if fb_hk is not None:
        if artifact_type not in HONEYTOKEN_FALLBACK_KINDS:
            return None
        expected_hk = HONEYTOKEN_FALLBACK_KINDS[artifact_type]
        if strict_honeytoken_kind and fb_hk != expected_hk:
            return None
        fb_hk = expected_hk

    try:
        art = get_fallback_artifact(
            artifact_type, honeytoken_kind=fb_hk, login_user=login_user
        )
        ws = world_state_slice or {}
        existing = {str(p) for p in (ws.get("existing_paths") or ()) if p}
        frozen = {str(p) for p in (ws.get("frozen_paths") or ()) if p}
        resolved_path = _resolve_non_colliding_path(
            art["target_path"], existing, frozen
        )
        if resolved_path is None:
            return None
        if resolved_path != art["target_path"]:
            art = {**art, "target_path": resolved_path}
        return GeneratedArtifact.model_validate(art).model_dump(mode="json")
    except Exception as exc:  # noqa: BLE001 - fallback helper must never raise
        log.warning("fallback artifact generation failed: %s", exc)
        return None


def run_generate_artifact(
    profile: AttackerProfile | Mapping[str, Any],
    proposal: ProposedAction | Mapping[str, Any],
    *,
    login_user: str = "deploy",
    universe_slice: Mapping[str, Any] | None = None,
    world_state_slice: Mapping[str, Any] | None = None,
    attacker_data: Any = None,
    honeytoken_kind: HoneytokenKind | str | None = None,
    session_id: str | None = None,
    identity_id: str | None = None,
) -> TaskResult:
    """Generate and hygiene-validate an artifact, falling back to fallback_artifacts.json."""
    prof = _as_dict(profile)
    act = _as_dict(proposal)

    raw_action = str(act.get("action") or "")
    if raw_action == ActionType.FLAG_FOR_SOC.value:
        return TaskResult(
            data=None,
            used_fallback=True,
            source="none",
            error="flag_for_soc does not generate an artifact",
            llm_result=None,
        )

    raw_type = act.get("artifact_type")
    try:
        at = (
            raw_type
            if isinstance(raw_type, ArtifactType)
            else ArtifactType(str(raw_type))
        )
    except ValueError:
        return TaskResult(
            data=None,
            used_fallback=True,
            source="none",
            error=f"unsupported artifact_type: {raw_type!r}",
            llm_result=None,
        )

    if at not in ACTIVE_FILE_ARTIFACT_TYPE_SET:
        return TaskResult(
            data=None,
            used_fallback=True,
            source="none",
            error=f"deferred artifact_type: {at.value}",
            llm_result=None,
        )

    safe_login_user = login_user if login_user in ALLOWED_LOGIN_USERS else "deploy"
    effective_hk: HoneytokenKind | None = None
    if raw_action == ActionType.PLANT_HONEYTOKEN.value:
        if at not in HONEYTOKEN_FALLBACK_KINDS:
            return TaskResult(
                data=None,
                used_fallback=True,
                source="none",
                error=f"artifact_type {at.value!r} does not support honeytoken planting",
                llm_result=None,
            )
        if honeytoken_kind is not None:
            try:
                effective_hk = (
                    honeytoken_kind
                    if isinstance(honeytoken_kind, HoneytokenKind)
                    else HoneytokenKind(str(honeytoken_kind))
                )
            except ValueError:
                return TaskResult(
                    data=None,
                    used_fallback=True,
                    source="none",
                    error=f"unsupported honeytoken_kind: {honeytoken_kind!r}",
                    llm_result=None,
                )
        else:
            effective_hk = HONEYTOKEN_FALLBACK_KINDS[at]

    explicit_hk = honeytoken_kind is not None
    scenario = f"{at.value}:honeytoken" if effective_hk is not None else at.value
    uni = dict(universe_slice) if universe_slice is not None else {}
    ws = dict(world_state_slice) if world_state_slice is not None else {}

    llm_res: dict[str, Any] | None = None
    err: str | None = None
    try:
        built = build_generate_artifact_prompt(
            profile=prof,
            action=act,
            login_user=safe_login_user,
            universe_slice=uni,
            world_state_slice=ws,
            attacker_data=attacker_data,
            honeytoken_kind=effective_hk,
        )
        llm_res = llm.generate(
            "generate_artifact",
            built["user"],
            LLM_OUTPUT_SCHEMAS["generate_artifact"],
            scenario=scenario,
            prompt_version=built["prompt_version"],
            system_prompt=built["system"],
            session_id=session_id,
            identity_id=identity_id,
        )
    except Exception as exc:  # noqa: BLE001
        err = str(exc)

    if err is None and llm_res is not None:
        if llm_res["status"] == "ok" and llm_res["data"] is not None:
            candidate = dict(llm_res["data"])
            if llm_res["source"] == "stub":
                if explicit_hk and effective_hk != HONEYTOKEN_FALLBACK_KINDS.get(at):
                    err = (
                        "stub fixture does not match honeytoken_kind "
                        f"{effective_hk.value!r}"
                    )
                elif safe_login_user != "deploy" and str(
                    candidate.get("target_path", "")
                ).startswith("/home/deploy/"):
                    candidate["target_path"] = str(candidate["target_path"]).replace(
                        "/home/deploy/", f"/home/{safe_login_user}/", 1
                    )
                    candidate["owner"] = safe_login_user
                    candidate["group"] = safe_login_user
            if err is None:
                try:
                    validated = apply_deterministic_artifact_fields(
                        candidate,
                        artifact_type=at,
                        honeytoken_kind=effective_hk,
                    )
                    violations = validate_artifact_hygiene(
                        validated,
                        universe=uni or None,
                        world_state=ws or None,
                    )
                    if not violations:
                        return TaskResult(
                            data=validated,
                            used_fallback=False,
                            source=str(llm_res["source"]),
                            error=None,
                            llm_result=llm_res,
                        )
                    err = "hygiene_invalid: " + "; ".join(violations)
                except Exception as exc:  # noqa: BLE001
                    err = f"post_validation_error: {exc}"
        else:
            err = llm_res.get("error") or f"llm status={llm_res.get('status')}"

    fb = _build_safe_fallback_artifact(
        at,
        honeytoken_kind=effective_hk,
        login_user=safe_login_user,
        world_state_slice=ws,
        strict_honeytoken_kind=explicit_hk,
    )
    if fb is None:
        return TaskResult(
            data=None,
            used_fallback=True,
            source="none",
            error=f"{err}; no non-colliding fallback path available",
            llm_result=llm_res,
        )
    return TaskResult(
        data=fb,
        used_fallback=True,
        source="fallback_artifact",
        error=err,
        llm_result=llm_res,
    )


def run_reason_unlabelled(
    event_payload: Mapping[str, Any],
    *,
    session_id: str | None = None,
    identity_id: str | None = None,
    scenario: str = "default",
) -> TaskResult:
    """Ask the LLM to guess a MITRE technique and goal hint for an unlabelled event."""
    fallback_data = UnlabelledReasoning(
        schema_version=SCHEMA_VERSION,
        technique_id=None,
        goal_hint=Goal.UNKNOWN,
        confidence=0.0,
    ).model_dump(mode="json")

    if (
        not isinstance(event_payload, Mapping)
        or not str(event_payload.get("text") or "").strip()
    ):
        return TaskResult(
            data=fallback_data,
            used_fallback=True,
            source="rule_only",
            error="empty_input",
            llm_result=None,
        )

    attacker_payload = {
        "source_type": event_payload.get("source_type"),
        "text": event_payload.get("text"),
    }

    try:
        built = build_prompt("reason_unlabelled", attacker_data=attacker_payload)
        llm_res = llm.generate(
            "reason_unlabelled",
            built["user"],
            LLM_OUTPUT_SCHEMAS["reason_unlabelled"],
            scenario=scenario,
            prompt_version=built["prompt_version"],
            system_prompt=built["system"],
            session_id=session_id,
            identity_id=identity_id,
        )
    except Exception as exc:  # noqa: BLE001
        return TaskResult(
            data=fallback_data,
            used_fallback=True,
            source="rule_only",
            error=str(exc),
            llm_result=None,
        )

    if llm_res["status"] == "ok" and llm_res["data"] is not None:
        try:
            validated = apply_deterministic_unlabelled_fields(llm_res["data"])
            return TaskResult(
                data=validated,
                used_fallback=False,
                source=str(llm_res["source"]),
                error=None,
                llm_result=llm_res,
            )
        except Exception as exc:  # noqa: BLE001
            err = f"post_validation_error: {exc}"
    else:
        err = llm_res.get("error") or f"llm status={llm_res.get('status')}"

    return TaskResult(
        data=fallback_data,
        used_fallback=True,
        source="rule_only",
        error=err,
        llm_result=llm_res,
    )


def _clean_single_line(value: Any, *, fallback: str = "unknown") -> str:
    """Strip control characters and collapse whitespace for safe SOC text fields."""
    text = "".join(
        " " if (ord(ch) < 32 or ord(ch) == 127) else ch for ch in str(value or "")
    )
    cleaned = " ".join(text.split())
    return cleaned or fallback


def build_template_soc_summary(
    *,
    profile: AttackerProfile | Mapping[str, Any] | None = None,
    labelled_events: Sequence[Mapping[str, Any]] = (),
    honeytoken_events: Sequence[Mapping[str, Any]] = (),
    end_reason: str | None = None,
) -> dict[str, Any]:
    """Build a deterministic plain-English SocSummary without copying raw attacker text."""
    prof = _as_dict(profile)
    try:
        goal = Goal(str(prof.get("goal") or Goal.UNKNOWN.value))
    except ValueError:
        goal = Goal.UNKNOWN
    try:
        confidence = float(prof.get("confidence", 0.0))
    except (TypeError, ValueError):
        confidence = 0.0

    labelled = _only_labelled(labelled_events)
    ht_count = len(honeytoken_events)

    if ht_count > 0:
        severity = Severity.HIGH
    elif goal in (Goal.CREDENTIAL_HUNTING, Goal.DATA_THEFT) and confidence >= 0.6:
        severity = Severity.MEDIUM
    else:
        severity = Severity.LOW

    goal_label = goal.value.replace("_", " ")
    if ht_count > 0:
        headline = (
            f"Session showed {goal_label} across {len(labelled)} labelled events "
            f"with {ht_count} honeytoken alert(s)."
        )
    else:
        headline = (
            f"Session showed {goal_label} across {len(labelled)} labelled events "
            f"(confidence {confidence:.2f})."
        )
    headline = headline[:200]

    key_events: list[str] = []
    if ht_count > 0:
        for ht in honeytoken_events[:5]:
            kind = _clean_single_line(
                ht.get("kind") or ht.get("source"), fallback="honeytoken"
            )
            key_events.append(f"Honeytoken triggered ({kind})"[:200])

    tech_counts = Counter(
        _clean_single_line(ev["technique_id"], fallback="")
        for ev in labelled
        if ev.get("technique_id")
    )
    tech_counts.pop("", None)
    for tech_id, count in tech_counts.most_common(6):
        key_events.append(f"Observed MITRE {tech_id} ({count} event(s))"[:200])

    if end_reason:
        safe_reason = _clean_single_line(end_reason, fallback="")
        if safe_reason:
            key_events.append(f"Session ended ({safe_reason})"[:200])
    if not key_events:
        key_events.append(f"Observed {len(labelled_events)} total session event(s)")

    summary = SocSummary(
        schema_version=SCHEMA_VERSION,
        headline=headline,
        goal=goal,
        key_events=key_events[:15],
        severity=severity,
    )
    return summary.model_dump(mode="json")


def run_soc_summary(
    *,
    profile: AttackerProfile | Mapping[str, Any] | None = None,
    labelled_events: Sequence[Mapping[str, Any]] = (),
    honeytoken_events: Sequence[Mapping[str, Any]] = (),
    end_reason: str | None = None,
    session_id: str | None = None,
    identity_id: str | None = None,
    scenario: str = "default",
) -> TaskResult:
    """Generate a structured SocSummary, falling back to a deterministic template summary."""
    prof = _as_dict(profile)
    if not prof and not labelled_events and not honeytoken_events:
        return TaskResult(
            data=build_template_soc_summary(
                profile=prof,
                labelled_events=labelled_events,
                honeytoken_events=honeytoken_events,
                end_reason=end_reason,
            ),
            used_fallback=True,
            source="template",
            error="empty_input",
            llm_result=None,
        )
    trusted_context: dict[str, Any] = {
        "profile": {
            "actor_type": prof.get("actor_type"),
            "goal": prof.get("goal"),
            "skill_level": prof.get("skill_level"),
            "domain": prof.get("domain"),
            "confidence": prof.get("confidence"),
            "events_seen": prof.get("events_seen"),
        },
        "honeytoken_events": [
            {
                "kind": ht.get("kind"),
                "source": ht.get("source"),
                "path": ht.get("path"),
            }
            for ht in honeytoken_events[:10]
        ],
        "end_reason": end_reason,
    }
    untrusted_timeline = [
        {
            "source_type": ev.get("source_type"),
            "technique_id": ev.get("technique_id"),
            "goal_hint": ev.get("goal_hint"),
            "rule_confidence": ev.get("rule_confidence"),
            "text": ev.get("text"),
        }
        for ev in labelled_events[-30:]
    ]

    try:
        built = build_prompt(
            "soc_summary",
            attacker_data=untrusted_timeline,
            context=trusted_context,
        )
        llm_res = llm.generate(
            "soc_summary",
            built["user"],
            LLM_OUTPUT_SCHEMAS["soc_summary"],
            scenario=scenario,
            prompt_version=built["prompt_version"],
            system_prompt=built["system"],
            session_id=session_id,
            identity_id=identity_id,
        )
    except Exception as exc:  # noqa: BLE001
        return TaskResult(
            data=build_template_soc_summary(
                profile=prof,
                labelled_events=labelled_events,
                honeytoken_events=honeytoken_events,
                end_reason=end_reason,
            ),
            used_fallback=True,
            source="template",
            error=str(exc),
            llm_result=None,
        )

    if llm_res["status"] == "ok" and llm_res["data"] is not None:
        try:
            validated = apply_deterministic_soc_summary_fields(llm_res["data"])
            return TaskResult(
                data=validated,
                used_fallback=False,
                source=str(llm_res["source"]),
                error=None,
                llm_result=llm_res,
            )
        except Exception as exc:  # noqa: BLE001
            err = f"post_validation_error: {exc}"
    else:
        err = llm_res.get("error") or f"llm status={llm_res.get('status')}"

    return TaskResult(
        data=build_template_soc_summary(
            profile=prof,
            labelled_events=labelled_events,
            honeytoken_events=honeytoken_events,
            end_reason=end_reason,
        ),
        used_fallback=True,
        source="template",
        error=err,
        llm_result=llm_res,
    )
