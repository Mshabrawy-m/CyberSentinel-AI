"""Write an independently authored, deterministic detector holdout dataset."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

OUT = Path(__file__).parents[1] / "tests" / "fixtures" / "detection_holdout"
BASE = datetime(2026, 10, 1, 12, tzinfo=UTC)
events: list[dict[str, object]] = []
labels: list[dict[str, object]] = []


def add(
    scenario: str,
    label: str,
    expected: list[str],
    *,
    src: str,
    minute: int = 0,
    second: int = 0,
    uri: str = "/",
    query: str = "",
    status: int = 200,
    ua: str = "Mozilla/5.0",
    user: str = "analyst",
    outcome: str = "success",
    action: str = "http_request",
    port: int | None = None,
) -> None:
    number = len(events) + 1
    event_id = f"HOLD-{number:04d}"
    events.append(
        {
            "id": event_id,
            "project_id": "PRJ-holdout",
            "asset_id": "AST-holdout",
            "ts": (BASE + timedelta(minutes=minute, seconds=second)).isoformat(),
            "src_ip": src,
            "dest_ip": "198.51.100.10",
            "dest_port": port,
            "user": user,
            "method": "GET",
            "uri": uri,
            "query": query,
            "status": status,
            "ua": ua,
            "action": action,
            "outcome": outcome,
            "tags": [],
            "assessment_activity": label == "assessment_activity",
        }
    )
    labels.append(
        {
            "event_id": event_id,
            "src_ip": src,
            "label": label,
            "scenario_id": scenario,
            "expected_rules": expected,
        }
    )


# Auth scenarios use threshold and sequence semantics as authored in the plan,
# independently of detector expressions.
for i in range(6):
    add("auth-failed-burst", "attack", ["R001"], src="203.0.113.11", second=i,
        outcome="failed_password", action="ssh_authentication")
for i in range(9):
    add("auth-spray-near", "attack", ["R001"], src="203.0.113.12", minute=20, second=i,
        user=f"account{i}", outcome="failed_password", action="ssh_authentication")
for i in range(10):
    add("auth-password-spray", "attack", ["R001", "R002"], src="203.0.113.13",
        minute=40, second=i, user=f"spray{i}", outcome="failed_password",
        action="ssh_authentication")
for i in range(5):
    add("auth-sequence", "attack", ["R001"], src="203.0.113.14",
        minute=60, second=i * 5, user="operator", outcome="failed_password",
        action="ssh_authentication")
add("auth-sequence", "attack", ["R003"], src="203.0.113.14", minute=60, second=30,
    user="operator", outcome="accepted_password", action="ssh_authentication")
for i in range(4):
    add("auth-low-and-slow", "benign", [], src="203.0.113.15", minute=80 + i * 3,
        user="alice", outcome="failed_password", action="ssh_authentication")

# Six semantically selected SQLi variants; no rule expressions are consulted here.
sqli = [
    ("UnIoN SeLeCt", ""),
    ("union/**/select", ""),
    ("%2527%2520OR%25201%253D1", ""),
    ("x' AND SLEEP(4)--", ""),
    ("id=7 OR 2=2", ""),
    ("UNION SELECT name FROM information_schema.tables", ""),
]
for i, (uri, query) in enumerate(sqli):
    add(
        "sqli-variant", "attack", ["R004"], src=f"203.0.113.{30+i}",
        uri=f"/search/{uri}", query=query,
    )
for i in range(5):
    add("sqli-error-sequence", "attack", ["R004", "R005"], src="203.0.113.40",
        minute=100, second=i, uri="/catalog?id=1%20UNION%20SELECT", status=500)

add("benign-union-blog", "benign", [], src="192.0.2.44",
    uri="/blog/union-select-history", ua="Mozilla/5.0")
add("benign-traversal-referrer", "benign", [], src="192.0.2.45",
    uri="/docs/install", ua="Mozilla/5.0")
add("benign-monitoring-agent", "benign", [], src="192.0.2.46",
    uri="/health", ua="MonitorBot/3.2 (scanner-compatible checks)")

for i, uri in enumerate(("/%2e%2e/%2e%2e/etc/passwd", "/..%252f..%252fetc/passwd")):
    add("traversal-encoded", "attack", ["R009"], src=f"203.0.113.{50+i}", uri=uri)
for i, uri in enumerate(("/%3CScRiPt%3Ealert(1)", "/search?q=javascript%3Aalert(1)",
                         "/x?x=%3Csvg%20onerror%3Dalert(1)%3E")):
    add("xss-encoded-case", "attack", ["R010"], src=f"203.0.113.{55+i}", uri=uri)
add("scanner-ua", "attack", ["R008"], src="203.0.113.60", uri="/robots.txt",
    ua="sqlmap/1.8")

for i in range(15):
    add("port-scan", "attack", ["R006"], src="203.0.113.70", minute=130,
        second=i, action="firewall_connection", port=20_000 + i)
for i in range(14):
    add("port-scan-near", "benign", [], src="203.0.113.71", minute=140,
        second=i, action="firewall_connection", port=21_000 + i)
for i in range(30):
    add("404-enumeration", "attack", ["R007"], src="203.0.113.72", minute=150,
        second=i, uri=f"/guess-{i}", status=404)
for i in range(29):
    add("404-enumeration-near", "benign", [], src="203.0.113.73", minute=160,
        second=i, uri=f"/old-{i}", status=404)

add("admin-off-hours", "attack", ["R011"], src="203.0.113.74", minute=12 * 60,
    uri="/admin/users", outcome="success")
add("admin-business-hours", "benign", [], src="192.0.2.74", minute=-120,
    uri="/admin/health", outcome="success")
add("ioc-source", "attack", ["R012"], src="203.0.113.200", uri="/status")
add("assessment-scanner", "assessment_activity", [], src="198.51.100.44",
    uri="/scan", ua="Nmap Scripting Engine")

OUT.mkdir(parents=True, exist_ok=True)
(OUT / "events.json").write_text(json.dumps(events, indent=2) + "\n", encoding="utf-8")
(OUT / "labels.json").write_text(
    json.dumps({"dataset": "independent-holdout-v1", "events": labels}, indent=2) + "\n",
    encoding="utf-8",
)
(OUT / "ioc_list.txt").write_text("203.0.113.200\n", encoding="utf-8")
(OUT / "README.md").write_text(
    "# Independent detector holdout\n\n"
    "Hand-authored synthetic event scenarios based on attack and benign behavior, "
    "not copied from detector regexes or generated from rule definitions. Labels "
    "use the dataset-v2 fields `label`, `scenario_id`, and `expected_rules`. "
    "The IOC list is an explicit evaluator input for R012.\n",
    encoding="utf-8",
)
print(f"Wrote {len(events)} events and labels to {OUT}")
