"""Measure bundled detection rules against the authored synthetic event labels."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

import pandas as pd

from modules.detection import DetectionEngine, parse_ioc_list
from modules.detection.loader import load_rules
from modules.soc.parsers import parse_auth_log, parse_clf_logs

ROOT = Path(__file__).parents[1]
DEMO = ROOT / "data" / "demo"
EXPECTED_LABELS = {
    "R001": ("brute_force", "auth.log"),
    "R002": ("brute_force", "auth.log"),
    "R003": ("brute_force", "auth.log"),
    "R004": ("sqli", "apache_combined.log"),
    "R005": ("sqli", "apache_combined.log"),
    "R006": ("port_scan", "firewall.csv"),
    "R007": ("404_enumeration", "apache_combined.log"),
    "R008": ("scanner", "apache_combined.log"),
    "R009": ("path_traversal", "apache_combined.log"),
    "R010": ("xss", "apache_combined.log"),
    "R011": ("admin_off_hours", "apache_combined.log"),
}


def _labeled_events() -> tuple[pd.DataFrame, dict[str, str], list[dict[str, object]]]:
    labels = json.loads((DEMO / "labels.json").read_text(encoding="utf-8"))["events"]
    by_source: dict[str, list[dict[str, object]]] = defaultdict(list)
    for item in labels:
        by_source[str(item["source"])].append(item)
    parsed = []
    raw_sources = {
        "apache_combined.log": (DEMO / "apache_combined.log").read_bytes(),
        "auth.log": (DEMO / "auth.log").read_bytes(),
    }
    results = {
        "apache_combined.log": parse_clf_logs(
            raw_sources["apache_combined.log"],
            "apache_combined.log",
            project_id="PRJ-evaluation",
            asset_id="AST-demo",
            timezone_name="UTC",
        ),
        "auth.log": parse_auth_log(
            raw_sources["auth.log"],
            "auth.log",
            project_id="PRJ-evaluation",
            asset_id="AST-demo",
            year=2026,
            timezone_name="UTC",
        ),
    }
    event_labels: dict[str, str] = {}
    for source_name, result in results.items():
        source_labels = sorted(by_source[source_name], key=lambda item: int(item["line_number"]))
        if len(result.events) != len(source_labels):
            raise ValueError(f"{source_name}: parsed event count does not match its labels")
        for event, label in zip(result.events, source_labels, strict=True):
            if label["label"] == "assessment_activity":
                event.tags.add("assessment_activity")
            parsed.append(event)
            event_labels[event.id] = str(label["label"])
    frame = pd.DataFrame(
        [
            {
                **event.model_dump(mode="python"),
                "assessment_activity": event.assessment_activity,
            }
            for event in parsed
        ]
    )
    frame["ts"] = pd.to_datetime(frame["ts"], utc=True)
    if len(frame) != len(labels):
        raise ValueError("parsed event total does not match labels.json")
    return frame, event_labels, labels


def evaluate() -> list[dict[str, object]]:
    frame, labels_by_id, raw_labels = _labeled_events()
    rules = load_rules(ROOT / "data" / "rules")
    iocs = parse_ioc_list((DEMO / "ioc_list.txt").read_bytes())
    eligible_ids = {
        event_id for event_id, label in labels_by_id.items() if label != "assessment_activity"
    }
    benign_ids = {event_id for event_id, label in labels_by_id.items() if label == "benign"}
    rows: list[dict[str, object]] = []
    # Rule-to-source restrictions make each metric reflect its actual input domain.
    source_by_id = dict(zip(frame["id"].astype(str), frame["source_id"].astype(str), strict=True))
    auth_source = next(
        str(event.source_id)
        for event in parse_auth_log(
            (DEMO / "auth.log").read_bytes(), "auth.log", project_id="p", asset_id="a",
            year=2026, timezone_name="UTC"
        ).events
    )
    web_source = next(
        str(event.source_id)
        for event in parse_clf_logs(
            (DEMO / "apache_combined.log").read_bytes(), "apache_combined.log",
            project_id="p", asset_id="a", timezone_name="UTC"
        ).events
    )
    for rule in rules:
        result = DetectionEngine().run(
            frame,
            [rule],
            ioc_ips=iocs,
            timezone_name="UTC",
        )
        predicted = {
            event_id for alert in result.alerts for event_id in alert.event_ids
        } & eligible_ids
        if rule.id == "R012":
            positives = {
                event_id
                for event_id in eligible_ids
                if labels_by_id[event_id] in {"sqli", "brute_force", "404_enumeration"}
            }
            domain_ids = eligible_ids
        elif rule.id in EXPECTED_LABELS:
            expected_label, source_name = EXPECTED_LABELS[rule.id]
            source_id = auth_source if source_name == "auth.log" else web_source
            domain_ids = {
                event_id for event_id in eligible_ids if source_by_id[event_id] == source_id
            }
            positives = {
                event_id for event_id in domain_ids if labels_by_id[event_id] == expected_label
            }
        else:
            domain_ids = set()
            positives = set()
        predicted &= domain_ids
        if rule.id == "R006" and rule.id in result.not_applicable:
            rows.append({"rule_id": rule.id, "state": "not applicable", "precision": None,
                         "recall": None, "f1": None, "benign_fpr": None, "tp": 0, "fp": 0,
                         "fn": 0, "benign_fp": 0, "benign_n": 0})
            continue
        tp = len(predicted & positives)
        fp = len(predicted - positives)
        fn = len(positives - predicted)
        precision = tp / (tp + fp) if tp + fp else None
        recall = tp / (tp + fn) if tp + fn else None
        f1 = (
            (2 * precision * recall / (precision + recall))
            if precision is not None and recall is not None and precision + recall
            else (0.0 if positives else None)
        )
        benign_domain = benign_ids & domain_ids
        benign_fp = len(predicted & benign_domain)
        state = "measured" if positives else "no labeled positive examples"
        rows.append(
            {
                "rule_id": rule.id,
                "state": state,
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "benign_fpr": benign_fp / len(benign_domain) if benign_domain else None,
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "benign_fp": benign_fp,
                "benign_n": len(benign_domain),
            }
        )
    return rows


if __name__ == "__main__":
    for row in evaluate():
        print(json.dumps(row, sort_keys=True))
