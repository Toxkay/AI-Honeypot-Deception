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
