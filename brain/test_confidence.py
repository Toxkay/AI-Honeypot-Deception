from brain.confidence import merge_confidence, rule_confidence


def test_no_events_gives_zero():
    assert rule_confidence([], "credential_hunting") == 0.0


def test_events_that_agree_add_up():
    events = [("credential_hunting", 0.5)] * 3
    assert rule_confidence(events, "credential_hunting") == 0.875


def test_mixed_behaviour_is_scaled_down():
    events = [
        ("credential_hunting", 0.5),
        ("credential_hunting", 0.5),
        ("reconnaissance", 0.9),
    ]
    assert rule_confidence(events, "credential_hunting") == 0.5


def test_no_agreeing_event_gives_zero():
    assert rule_confidence([("reconnaissance", 0.9)], "credential_hunting") == 0.0


def test_merge_takes_the_lower_score():
    assert merge_confidence(0.9, 0.7) == 0.7
    assert merge_confidence(0.4, 0.8) == 0.4
