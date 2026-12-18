"""Generate deterministic scenario-based SOC and pentest demo data."""

from __future__ import annotations

import argparse
import csv
import io
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

TARGET_IP = "10.20.0.10"
TARGET_HOST = "app.example.test"
TESTER_IP = "10.99.0.5"
IOC_IP = "203.0.113.200"
BASE_TIME = datetime(2026, 12, 13, 10, 0, tzinfo=UTC)
RULE_IDS = tuple(f"R{number:03d}" for number in range(1, 13))


def format_clf_line(
    src_ip: str, timestamp: datetime, uri: str, status: int, size: int, ua: str
) -> str:
    """Render one Apache Combined Log line shared by demos and diagnostics."""
    return (
        f'{src_ip} - - [{timestamp.strftime("%d/%b/%Y:%H:%M:%S +0000")}] '
        f'"GET {uri} HTTP/1.1" {status} {size} "-" "{ua}"'
    )


def build_synthetic_clf_payload(count: int, seed: int = 281) -> bytes:
    """Generate bounded benign CLF rows using the regular demo record format."""
    if not 1 <= count <= 100_000:
        raise ValueError("CLF generation count must be between 1 and 100,000.")
    rng = random.Random(seed)  # nosec B311
    paths = ("/", "/health", "/docs/start", "/products", "/login", "/old-page")
    agents = (
        "SyntheticBrowser/1.0", "Mozilla/5.0 (X11; Linux x86_64)", "curl/8.4.0",
        "SyntheticMonitor/2.0",
    )
    rows = []
    for index in range(count):
        client = f"192.0.2.{index % 250 + 1}"
        timestamp = BASE_TIME + timedelta(seconds=index)
        status = 404 if index % 97 == 0 else (500 if index % 997 == 0 else 200)
        rows.append(
            format_clf_line(
                client, timestamp, paths[index % len(paths)], status,
                # Synthetic data only.
                rng.choice([180, 240, 320, 512]),  # nosec B311
                agents[index % len(agents)],
            )
        )
    payload = ("\n".join(rows) + "\n").encode("utf-8")
    if len(payload) > 20 * 1024 * 1024:
        raise ValueError("Generated CLF payload exceeds the 20 MiB upload limit.")
    return payload


def build_demo_files(seed: int = 281) -> dict[str, bytes]:
    """Return reproducible ≤2 MB data with positive and near-miss cases for every rule."""
    rng = random.Random(seed)  # nosec B311
    apache: list[str] = []
    auth: list[str] = []
    firewall_rows: list[dict[str, str]] = []
    labels: list[dict[str, object]] = []
    auth_sequence = 0
    web_sequence = 0
    connection_sequence = 0

    def label_event(
        source: str,
        line_number: int,
        label: str,
        scenario_id: str,
        expected_rules: tuple[str, ...],
        src_ip: str,
        **details: object,
    ) -> None:
        labels.append(
            {
                "source": source,
                "line_number": line_number,
                "label": label,
                "scenario_id": scenario_id,
                "expected_rules": list(expected_rules),
                "src_ip": src_ip,
                **details,
            }
        )

    def add_web(
        timestamp: datetime,
        scenario_id: str,
        label: str,
        expected_rules: tuple[str, ...],
        src_ip: str,
        uri: str,
        status: int = 200,
        ua: str | None = None,
    ) -> None:
        nonlocal web_sequence
        web_sequence += 1
        # Synthetic data only.
        agent = ua or rng.choice(  # nosec B311
            [
                "SyntheticBrowser/1.0",
                "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0",
                "curl/8.4.0",
                "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)",
            ]
        )
        apache.append(
            format_clf_line(
                src_ip, timestamp, uri, status,
                # Synthetic data only.
                rng.choice([180, 240, 320, 512]),  # nosec B311
                agent,
            )
        )
        label_event(
            "apache_combined.log",
            web_sequence,
            label,
            scenario_id,
            expected_rules,
            src_ip,
            uri=uri,
            status=status,
            ua=agent,
        )

    def add_auth(
        timestamp: datetime,
        scenario_id: str,
        label: str,
        expected_rules: tuple[str, ...],
        src_ip: str,
        user: str,
        outcome: str,
        port: int,
    ) -> None:
        nonlocal auth_sequence
        auth_sequence += 1
        stamp = f"{timestamp.strftime('%b')} {timestamp.day:2d} {timestamp:%H:%M:%S}"
        if outcome == "accepted_password":
            message = f"Accepted password for {user} from {src_ip} port {port} ssh2"
        elif outcome == "accepted_publickey":
            message = f"Accepted publickey for {user} from {src_ip} port {port} ssh2"
        elif outcome == "failed_invalid_user_password":
            message = f"Failed password for invalid user {user} from {src_ip} port {port} ssh2"
        else:
            message = f"Failed password for {user} from {src_ip} port {port} ssh2"
        auth.append(f"{stamp} app sshd[{5000 + auth_sequence}]: {message}")
        label_event(
            "auth.log",
            auth_sequence,
            label,
            scenario_id,
            expected_rules,
            src_ip,
            user=user,
            outcome=outcome,
        )

    def add_connection(
        timestamp: datetime,
        scenario_id: str,
        label: str,
        expected_rules: tuple[str, ...],
        src_ip: str,
        dest_port: int,
    ) -> None:
        nonlocal connection_sequence
        connection_sequence += 1
        firewall_rows.append(
            {
                "ts": timestamp.isoformat(),
                "src": src_ip,
                "dest_ip": TARGET_IP,
                "dest_port": str(dest_port),
            }
        )
        label_event(
            "firewall.csv",
            connection_sequence + 1,
            label,
            scenario_id,
            expected_rules,
            src_ip,
            dest_ip=TARGET_IP,
            dest_port=dest_port,
        )

    # Meaningful benign denominators: normal traffic includes some 404 and 500 responses.
    paths = ["/", "/health", "/robots.txt", "/assets/app.js", "/users", "/products"]
    benign_statuses = [200] * 76 + [301] * 8 + [404] * 12 + [500] * 4
    for index in range(3_200):
        src = f"192.0.2.{100 + (index % 140)}"
        uri = paths[index % len(paths)]
        status = benign_statuses[index % len(benign_statuses)]
        add_web(
            BASE_TIME + timedelta(seconds=index),
            "benign-web-baseline",
            "benign",
            (),
            src,
            uri,
            status,
        )

    for index in range(520):
        timestamp = BASE_TIME + timedelta(seconds=3_300 + index * 2)
        src = f"192.0.2.{100 + (index % 140)}"
        if index % 100 == 37:
            outcome = "failed_password"
        else:
            outcome = "accepted_publickey" if index % 5 == 0 else "accepted_password"
        add_auth(timestamp, "benign-auth-baseline", "benign", (), src, f"user{index % 45}", outcome,
                 2200 + index % 300)

    # Auth scenarios. A multi-rule scenario records every rule whose threshold it crosses.
    t = BASE_TIME + timedelta(days=1)
    for index in range(5):
        add_auth(t + timedelta(seconds=index * 8), "R001-positive", "attack", ("R001",),
                 "198.51.100.10", "admin", "failed_password", 3000 + index)
    t = BASE_TIME + timedelta(days=1, hours=2)
    for index in range(4):
        add_auth(t + timedelta(seconds=index * 8), "R001-near-miss", "benign", (),
                 "198.51.100.11", "admin", "failed_password", 3100 + index)

    t = BASE_TIME + timedelta(days=2)
    for index in range(10):
        add_auth(t + timedelta(seconds=index * 4), "R002-positive", "attack", ("R001", "R002"),
                 "198.51.100.20", f"user-{index}", "failed_password", 3200 + index)
    t = BASE_TIME + timedelta(days=2, hours=2)
    for index in range(9):
        add_auth(
            t + timedelta(seconds=index * 4), "R002-near-miss", "attack", ("R001",),
            "198.51.100.21", f"user-{index}", "failed_password", 3300 + index
        )

    t = BASE_TIME + timedelta(days=3)
    for index in range(5):
        add_auth(t + timedelta(seconds=index * 10), "R003-positive", "attack", ("R001",),
                 "198.51.100.30", "operator", "failed_password", 3400 + index)
    add_auth(t + timedelta(seconds=55), "R003-positive", "attack", ("R003",),
             "198.51.100.30", "operator", "accepted_password", 3410)
    t = BASE_TIME + timedelta(days=3, hours=2)
    for index in range(4):
        add_auth(t + timedelta(seconds=index * 10), "R003-near-miss", "benign", (),
                 "198.51.100.31", "operator", "failed_password", 3420 + index)
    add_auth(t + timedelta(seconds=55), "R003-near-miss", "benign", (),
             "198.51.100.31", "operator", "accepted_password", 3430)

    # HTTP rule scenarios, separated by hours so windows cannot bleed between cases.
    t = BASE_TIME + timedelta(days=4)
    for index in range(3):
        add_web(t + timedelta(seconds=index * 10), "R004-positive", "attack", ("R004",),
                "198.51.100.40", "/search?q=union%20select%20name")
    t = BASE_TIME + timedelta(days=4, hours=2)
    add_web(t, "R004-near-miss", "benign", (), "198.51.100.41",
            "/search?q=%25252527%252520OR%2525201%253D1")

    t = BASE_TIME + timedelta(days=5)
    suspicious_uri = "/search?q=union%20select%20name"
    add_web(t, "R005-positive", "attack", ("R004",), "198.51.100.50", suspicious_uri)
    for index in range(5):
        add_web(t + timedelta(seconds=5 + index * 10), "R005-positive", "attack",
                ("R004", "R005"), "198.51.100.50", suspicious_uri, status=500)
    t = BASE_TIME + timedelta(days=5, hours=2)
    add_web(t, "R005-near-miss", "attack", ("R004",), "198.51.100.51", suspicious_uri)
    for index in range(4):
        add_web(t + timedelta(seconds=5 + index * 10), "R005-near-miss", "attack",
                ("R004",), "198.51.100.51", suspicious_uri, status=500)

    t = BASE_TIME + timedelta(days=6)
    for index in range(15):
        add_connection(t + timedelta(seconds=index), "R006-positive", "attack", ("R006",),
                       "198.51.100.60", 1000 + index)
    t = BASE_TIME + timedelta(days=6, hours=2)
    for index in range(14):
        add_connection(t + timedelta(seconds=index), "R006-near-miss", "benign", (),
                       "198.51.100.61", 2000 + index)

    t = BASE_TIME + timedelta(days=7)
    for index in range(30):
        add_web(t + timedelta(seconds=index), "R007-positive", "attack", ("R007",),
                "198.51.100.70", f"/missing/{index}", status=404)
    t = BASE_TIME + timedelta(days=7, hours=2)
    for index in range(29):
        add_web(t + timedelta(seconds=index), "R007-near-miss", "benign", (),
                "198.51.100.71", f"/missing/{index}", status=404)

    t = BASE_TIME + timedelta(days=8)
    add_web(t, "R008-positive", "attack", ("R008",), "198.51.100.80", "/", ua="sqlmap/1.8")
    add_web(t + timedelta(hours=2), "R008-near-miss", "benign", (), "198.51.100.81", "/",
            ua="SyntheticBrowser/1.0")

    t = BASE_TIME + timedelta(days=9)
    add_web(t, "R009-positive", "attack", ("R009",), "198.51.100.90",
            "/download?file=..%2F..%2Fetc%2Fpasswd")
    add_web(t + timedelta(hours=2), "R009-near-miss", "benign", (), "198.51.100.91",
            "/download?file=report.txt")

    t = BASE_TIME + timedelta(days=10)
    add_web(t, "R010-positive", "attack", ("R010",), "198.51.100.100",
            "/comment?body=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
    add_web(t + timedelta(hours=2), "R010-near-miss", "benign", (), "198.51.100.101",
            "/comment?body=plain-text")

    add_web(datetime(2026, 12, 24, 2, 0, tzinfo=UTC), "R011-positive", "attack", ("R011",),
            "198.51.100.110", "/admin/login")
    add_web(datetime(2026, 12, 24, 10, 0, tzinfo=UTC), "R011-near-miss", "benign", (),
            "198.51.100.111", "/admin/login")

    t = BASE_TIME + timedelta(days=12)
    add_web(t, "R012-positive", "attack", ("R012",), IOC_IP, "/health")
    add_web(t + timedelta(hours=2), "R012-near-miss", "benign", (), "198.51.100.121", "/health")

    # Tester activity remains labeled but should be suppressed before rule evaluation.
    for index in range(4):
        add_web(BASE_TIME + timedelta(days=13, seconds=index), "assessment-noise",
                "assessment_activity", (), TESTER_IP, f"/scan/{index}", status=404,
                ua="DemoScanner/1.0")

    apache_bytes = ("\n".join(apache) + "\n").encode("utf-8")
    auth_bytes = ("\n".join(auth) + "\n").encode("utf-8")
    csv_buffer = io.StringIO(newline="")
    writer = csv.DictWriter(
        csv_buffer,
        fieldnames=["ts", "src", "dest_ip", "dest_port"],
        lineterminator="\n",
    )
    writer.writeheader()
    writer.writerows(firewall_rows)
    firewall_bytes = csv_buffer.getvalue().encode("utf-8")

    nmap = (
        '<?xml version="1.0"?>\n'
        '<nmaprun scanner="nmap" args="synthetic demo fixture">'
        '<host><status state="up"/><address addr="10.20.0.10" addrtype="ipv4"/>'
        '<hostnames><hostname name="app.example.test" type="user"/></hostnames>'
        '<ports><port protocol="tcp" portid="443"><state state="open"/>'
        '<service name="https" product="Synthetic Web Service" version="1.0"/>'
        "</port></ports></host></nmaprun>\n"
    ).encode("utf-8")
    zap = {
        "@version": "synthetic",
        "site": [{
            "name": f"https://{TARGET_HOST}", "host": TARGET_HOST,
            "alerts": [{
                "pluginid": "demo-sqli-001", "alert": "Synthetic SQL injection indicator",
                "riskcode": "3", "confidence": "2", "cweid": "89", "wascid": "19",
                "desc": "Synthetic SQLi evidence aligned to a labeled demo scenario.",
                "solution": "Use parameterized queries.",
                "reference": "https://example.test/synthetic-reference",
                "instances": [{
                    "uri": f"https://{TARGET_HOST}/search?q=union%20select%20name",
                    "method": "GET", "param": "q", "attack": "synthetic SQLi marker",
                    "evidence": "synthetic SQL error marker",
                }],
            }],
        }],
    }
    notes = {
        "R004_prior_dataset_miss": (
            "Prior v1 apache_combined.log line 12 (/search?q=%27%20OR%201%3D1--, "
            "198.51.100.27, status 500) matched the R004 SQLi expression. It was omitted "
            "from alert evidence because the rule emitted only at its first threshold crossing "
            "and did not include later events in the same qualifying window. The v2 engine "
            "captures all events in that qualifying window; the detector expression needed "
            "no expansion."
        )
    }
    files = {
        "apache_combined.log": apache_bytes,
        "auth.log": auth_bytes,
        "firewall.csv": firewall_bytes,
        "ioc_list.txt": (
            "# Synthetic IPv4 indicator used by R012\n" + IOC_IP + "\n"
        ).encode("utf-8"),
        "nmap_demo.xml": nmap,
        "zap_demo.json": (json.dumps(zap, sort_keys=True, separators=(",", ":")) + "\n").encode(
            "utf-8"
        ),
        "labels.json": (
            json.dumps(
                {"dataset": "synthetic-v2", "version": 2, "seed": seed,
                 "events": labels, "scenario_notes": notes},
                sort_keys=True,
                indent=2,
            )
            + "\n"
        ).encode("utf-8"),
    }
    total_lines = len(apache) + len(auth) + len(firewall_rows)
    if total_lines > 20_000 or sum(map(len, files.values())) >= 2 * 1024 * 1024:
        raise ValueError("Generated demo dataset exceeded its configured safety size.")
    return files


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=281)
    parser.add_argument("--output-dir", type=Path, default=Path("data/demo"))
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, content in build_demo_files(args.seed).items():
        (args.output_dir / name).write_bytes(content)


if __name__ == "__main__":
    main()
