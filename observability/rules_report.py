"""Print how well the rules agree with the hand-labelled answer key.

    uv run python -m observability.rules_report

It prints what the plan asks for: counts of true positives, false positives and
false negatives, then precision, recall and F1 per goal, the accuracy, and a
confusion matrix showing which goals are mistaken for which. The numbers are small
because the key is small, so the raw counts are shown next to the percentages.
"""

from collections import Counter

from .rules import label_event
from .rules_key import KEY, NONE

CLASSES = ("credential_hunting", "reconnaissance", "data_theft", "unknown", NONE)


def predict(item) -> tuple[str | None, str]:
    label = label_event(item.event)
    if label is None or not label.match.labelled:
        return None, NONE
    return label.match.technique_id, label.match.goal


def evaluate() -> dict:
    confusion: Counter = Counter()  # (expected goal, predicted goal) -> count
    technique_hits = technique_total = 0
    wrong = []
    for item in KEY:
        technique, goal = predict(item)
        confusion[(item.goal, goal)] += 1
        if item.goal != NONE and goal != NONE:
            technique_total += 1
            technique_hits += technique == item.technique
        if (technique, goal) != (item.technique, item.goal):
            wrong.append((item, technique, goal))
    per_class = {}
    for c in CLASSES:
        tp = confusion[(c, c)]
        fp = sum(confusion[(o, c)] for o in CLASSES if o != c)
        fn = sum(confusion[(c, o)] for o in CLASSES if o != c)
        precision = tp / (tp + fp) if tp + fp else 1.0
        recall = tp / (tp + fn) if tp + fn else 1.0
        f1 = (
            2 * precision * recall / (precision + recall) if precision + recall else 0.0
        )
        per_class[c] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }
    total = len(KEY)
    correct = sum(confusion[(c, c)] for c in CLASSES)
    return {
        "total": total,
        "goal_accuracy": correct / total,
        "technique_accuracy": technique_hits / technique_total
        if technique_total
        else 1.0,
        "technique_hits": technique_hits,
        "technique_total": technique_total,
        "per_class": per_class,
        "confusion": confusion,
        "wrong": wrong,
    }


def main() -> None:
    r = evaluate()
    print(f"Items in the key: {r['total']}")
    print(f"Goal accuracy: {r['goal_accuracy']:.1%}")
    print(
        f"Technique accuracy (when both say there is a label): "
        f"{r['technique_hits']}/{r['technique_total']} = {r['technique_accuracy']:.1%}\n"
    )
    print(
        f"{'class':20} {'TP':>3} {'FP':>3} {'FN':>3} {'precision':>10} {'recall':>8} {'F1':>6}"
    )
    for c in CLASSES:
        m = r["per_class"][c]
        print(
            f"{c:20} {m['tp']:>3} {m['fp']:>3} {m['fn']:>3} "
            f"{m['precision']:>10.2f} {m['recall']:>8.2f} {m['f1']:>6.2f}"
        )
    print("\nConfusion matrix (rows: expected, columns: predicted)")
    print(f"{'':20}" + "".join(f"{c[:11]:>13}" for c in CLASSES))
    for e in CLASSES:
        print(f"{e:20}" + "".join(f"{r['confusion'][(e, p)]:>13}" for p in CLASSES))
    print("\nDisagreements:")
    for item, technique, goal in r["wrong"]:
        what = (
            item.event.payload.get("command")
            or item.event.payload.get("path")
            or item.event.payload
        )
        gap = " [known gap]" if item.gap else ""
        print(
            f"  {str(what)[:50]:50} expected {item.technique}/{item.goal}, got {technique}/{goal}{gap}"
        )


if __name__ == "__main__":
    main()
