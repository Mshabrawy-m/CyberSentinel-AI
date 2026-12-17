"""Evaluate the independently authored detection holdout against expected_rules."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

import pandas as pd

from modules.detection import DetectionEngine, parse_ioc_list
from modules.detection.loader import load_rules

ROOT = Path(__file__).parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "detection_holdout"


def evaluate() -> tuple[list[dict[str, object]], list[dict[str, str]], list[dict[str, str]]]:
    events = json.loads((FIXTURE / "events.json").read_text(encoding="utf-8"))
    labels = json.loads((FIXTURE / "labels.json").read_text(encoding="utf-8"))["events"]
    label_by_id = {row["event_id"]: row for row in labels}
    frame = pd.DataFrame(events)
    frame["ts"] = pd.to_datetime(frame["ts"], utc=True)
    frame["assessment_activity"] = frame["assessment_activity"].astype(bool)
    result = DetectionEngine().run(
        frame,
        load_rules(ROOT / "data" / "rules"),
        ioc_ips=parse_ioc_list((FIXTURE / "ioc_list.txt").read_bytes()),
        timezone_name="UTC",
    )
    predictions: dict[str, set[str]] = defaultdict(set)
    for alert in result.alerts:
        predictions[alert.rule_id].update(alert.event_ids)
    eligible = {row["event_id"] for row in labels if row["label"] != "assessment_activity"}
    benign = {row["event_id"] for row in labels if row["label"] == "benign"}
    rows = []
    misses: list[dict[str, str]] = []
    false_positives: list[dict[str, str]] = []
    for number in range(1, 13):
        rule_id = f"R{number:03d}"
        predicted = predictions[rule_id] & eligible
        if rule_id == "R012":
            iocs = parse_ioc_list((FIXTURE / "ioc_list.txt").read_bytes())
            positives = {
                row["event_id"] for row in labels
                if row["event_id"] in eligible and row.get("src_ip") in iocs
            }
        else:
            positives = {
                row["event_id"] for row in labels
                if row["event_id"] in eligible and rule_id in row["expected_rules"]
            }
        tp = len(predicted & positives)
        fp = len(predicted - positives)
        fn = len(positives - predicted)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        rows.append({"rule_id": rule_id, "tp": tp, "fp": fp, "fn": fn,
                     "precision": precision, "recall": recall, "f1": f1,
                     "benign_fp": len(predicted & benign), "benign_n": len(benign)})
        for event_id in sorted(positives - predicted):
            misses.append({"rule_id": rule_id, "event_id": event_id,
                           "scenario": str(label_by_id[event_id]["scenario_id"]),
                           "reason": "Expected scenario event was not included in a rule alert."})
        for event_id in sorted(predicted - positives):
            label = label_by_id[event_id]
            reason = (
                "Benign look-alike activated the rule."
                if label["label"] == "benign"
                else "Rule alert included an event outside its labeled scenario."
            )
            false_positives.append(
                {
                    "rule_id": rule_id,
                    "event_id": event_id,
                    "scenario": str(label["scenario_id"]),
                    "reason": reason,
                }
            )
    return rows, misses, false_positives


if __name__ == "__main__":
    metrics, misses, false_positives = evaluate()
    print(json.dumps({"metrics": metrics, "misses": misses,
                      "false_positives": false_positives}, indent=2, sort_keys=True))
