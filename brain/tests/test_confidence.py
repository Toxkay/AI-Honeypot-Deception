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


def test_rules_goals_match_brain_goal_enum():
    from brain.contracts import Goal
    from observability import rules

    assert set(rules.GOAL_PRIORITY) == {g.value for g in Goal}


def test_rules_classify_feeds_brain_rule_confidence():
    from observability import rules

    cred_matches = [
        rules.classify("web", "/.env"),
        rules.classify("ssh", "cat ~/.aws/credentials"),
        rules.classify("ssh", "grep -rn AWS_ACCESS_KEY /opt"),
    ]
    cred_events = [(m.goal, m.confidence) for m in cred_matches]
    assert all(g == "credential_hunting" for g, _ in cred_events)
    cred_score = rule_confidence(cred_events, "credential_hunting")
    assert cred_score >= 0.6
    assert merge_confidence(cred_score, 0.8) == min(cred_score, 0.8)

    recon_matches = [
        rules.classify("ssh", "whoami; uname -a"),
        rules.classify("ssh", "ls -la /home/deploy"),
        rules.classify("ssh", "ip addr"),
    ]
    recon_events = [(m.goal, m.confidence) for m in recon_matches]
    assert all(g == "reconnaissance" for g, _ in recon_events)
    recon_score = rule_confidence(recon_events, "reconnaissance")
    assert recon_score >= 0.6
