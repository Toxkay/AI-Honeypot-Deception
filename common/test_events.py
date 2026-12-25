import pytest
from pydantic import ValidationError

from common.events import Door, Event, EventType


def test_event_roundtrip_through_json():
    e = Event(door=Door.SSH, type=EventType.SSH_COMMAND, payload={"command": "ls"})
    text = e.model_dump_json()
    assert Event.model_validate_json(text) == e


def test_missing_door_is_rejected():
    with pytest.raises(ValidationError):
        Event(type=EventType.SSH_COMMAND)


def test_unknown_field_is_rejected():
    with pytest.raises(ValidationError):
        Event(door=Door.SSH, type=EventType.SSH_COMMAND, sesion_id="typo")


NEW_TYPES = [
    "session_started",
    "session_ended",
    "gate_decision",
    "capacity_denied",
    "ip_blocked",
    "container_error",
    "container_resources",
    "event_labelled",
    "honeytoken_planted",
    "soc_summary",
]


def test_default_schema_version_is_1_0():
    e = Event(door=Door.SSH, type=EventType.SSH_COMMAND)
    assert e.schema_version == "1.0"


@pytest.mark.parametrize("name", NEW_TYPES)
def test_new_types_are_accepted(name):
    e = Event(door=Door.INTERNAL, type=name, payload={"example": 1})
    assert e.type == EventType(name)
    assert Event.model_validate_json(e.model_dump_json()) == e


def test_unknown_type_is_still_rejected():
    with pytest.raises(ValidationError):
        Event(door=Door.SSH, type="not_a_real_type")
