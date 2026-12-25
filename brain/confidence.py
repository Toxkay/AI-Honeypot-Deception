# How the Brain turns per-event rule scores into the profile confidence.
# D guarantees one rule confidence (0 to 1) on every labelled event.
# The Brain (this file) does the combining and the final merge.


def rule_confidence(events, goal):
    # events: list of (goal_hint, confidence) for the labelled events used in the profile
    # goal: the goal the profile ended up with
    # Events that agree with the goal add up like independent evidence (noisy-OR),
    # then the score is scaled by the share of events that agree, so mixed
    # behaviour does not look certain.
    if not events:
        return 0.0
    agreeing = [c for hint, c in events if hint == goal]
    if not agreeing:
        return 0.0
    miss = 1.0
    for c in agreeing:
        miss *= 1.0 - min(max(c, 0.0), 1.0)
    return round((1.0 - miss) * len(agreeing) / len(events), 4)


def merge_confidence(rule_score, llm_score):
    # the profile confidence is the lower of the two scores
    return min(rule_score, llm_score)
