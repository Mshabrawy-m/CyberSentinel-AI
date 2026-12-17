"""Measure rule event coverage against labels.json v2 expected_rules."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

import pandas as pd

from modules.detection import DetectionEngine, parse_ioc_list
from modules.detection.loader import load_rules
from modules.soc.parsers import parse_auth_log, parse_clf_logs, parse_tabular_logs

ROOT = Path(__file__).parents[1]
DEMO = ROOT / "data" / "demo"
FIREWALL_MAPPING = {
    "ts": "ts",
    "src_ip": "src",
    "dest_ip": "dest_ip",
    "dest_port": "dest_port",
}


def _parsed_events() -> tuple[pd.DataFrame, dict[str, dict[str, object]], set[str]]:
    labels_payload = json.loads((DEMO / "labels.json").read_text(encoding="utf-8"))
    labels: list[dict[str, object]] = labels_payload["events"]
    labels_by_source: dict[str, list[dict[str, object]]] = defaultdict(list)
    for label in labels:
        labels_by_source[str(label["source"])].append(label)
    parsed = {
        "apache_combined.log": parse_clf_logs(
            (DEMO / "apache_combined.log").read_bytes(),
            "apache_combined.log",
            project_id="PRJ-evaluation",
            asset_id="AST-demo",
            timezone_name="UTC",
        ).events,
        "auth.log": parse_auth_log(
            (DEMO / "auth.log").read_bytes(),
            "auth.log",
            project_id="PRJ-evaluation",
            asset_id="AST-demo",
            year=2026,
            timezone_name="UTC",
        ).events,
        "firewall.csv": parse_tabular_logs(
            (DEMO / "firewall.csv").read_bytes(),
            "firewall.csv",
            project_id="PRJ-evaluation",
            asset_id="AST-demo",
            format="csv",
            mapping=FIREWALL_MAPPING,
            timezone_name="UTC",
        ).events,
    }
    event_metadata: dict[str, dict[str, object]] = {}
    all_events = []
    for source, events in parsed.items():
        source_labels = sorted(
            labels_by_source[source], key=lambda item: int(item["line_number"])
        )
        if len(events) != len(source_labels):
            raise ValueError(f"{source}: parser count does not match the labels")
        for event, label in zip(events, source_labels, strict=True):
            if label["label"] == "assessment_activity":
                event.tags.add("assessment_activity")
            event_metadata[event.id] = label
            all_events.append(event)
    if len(all_events) != len(labels):
        raise ValueError("Parsed event count does not match labels.json")
    frame = pd.DataFrame(
        [
            {**event.model_dump(mode="python"),
             "assessment_activity": event.assessment_activity}
            for event in all_events
        ]
    )
    frame["ts"] = pd.to_datetime(frame["ts"], utc=True)
    return frame, event_metadata, parse_ioc_list((DEMO / "ioc_list.txt").read_bytes())


def evaluate() -> tuple[list[dict[str, object]], dict[str, bool]]:
    """Return per-rule event metrics and exact-rule near-miss results."""
    frame, metadata, ioc_ips = _parsed_events()
    result = DetectionEngine().run(
        frame,
        load_rules(ROOT / "data" / "rules"),
        ioc_ips=ioc_ips,
        timezone_name="UTC",
    )
    eligible_ids = {
        event_id
        for event_id, label in metadata.items()
        if label["label"] != "assessment_activity"
    }
    benign_ids = {
        event_id for event_id in eligible_ids if metadata[event_id]["label"] == "benign"
    }
    predictions: dict[str, set[str]] = defaultdict(set)
    for alert in result.alerts:
        predictions[alert.rule_id].update(alert.event_ids)

    rows = []
    near_miss_results = {}
    for rule_id in (f"R{number:03d}" for number in range(1, 13)):
        predicted = predictions[rule_id] & eligible_ids
        if rule_id == "R012":
            positives = {
                event_id
                for event_id in eligible_ids
                if str(metadata[event_id]["src_ip"]) in ioc_ips
            }
        else:
            positives = {
                event_id
                for event_id in eligible_ids
                if rule_id in metadata[event_id]["expected_rules"]
            }
        tp = len(predicted & positives)
        fp = len(predicted - positives)
        fn = len(positives - predicted)
        precision = tp / (tp + fp) if tp + fp else None
        recall = tp / (tp + fn) if tp + fn else None
        f1 = (
            2 * precision * recall / (precision + recall)
            if precision is not None and recall is not None and precision + recall
            else (0.0 if positives else None)
        )
        benign_fp = len(predicted & benign_ids)
        near_ids = {
            event_id
            for event_id, label in metadata.items()
            if label["scenario_id"] == f"{rule_id}-near-miss"
        }
        near_fire = bool(predicted & near_ids)
        near_miss_results[rule_id] = near_fire
        state = (
            "not applicable: no destination-port data"
            if rule_id in result.not_applicable
            else "no positive examples"
            if not positives
            else "measured"
        )
        rows.append(
            {
                "rule_id": rule_id,
                "state": state,
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "benign_fp": benign_fp,
                "benign_n": len(benign_ids),
                "benign_fpr": benign_fp / len(benign_ids) if benign_ids else None,
                "near_miss_fired": near_fire,
            }
        )
    return rows, near_miss_results


if __name__ == "__main__":
    metrics, near_misses = evaluate()
    for row in metrics:
        print(json.dumps(row, sort_keys=True))
    print(json.dumps({"near_miss_fired_by_rule": near_misses}, sort_keys=True))
