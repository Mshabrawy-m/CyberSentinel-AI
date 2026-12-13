"""Generate a small, deterministic, entirely synthetic SOC/pentest dataset."""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

TARGET_IP = "10.20.0.10"
TARGET_HOST = "app.example.test"
TESTER_IP = "10.99.0.5"
ATTACKER_IP = "198.51.100.27"
SECOND_ATTACKER_IP = "203.0.113.44"
BASE_TIME = "13/Dec/2026:10:00:00 +0000"


def build_demo_files(seed: int = 281) -> dict[str, bytes]:
    """Return reproducible synthetic log, IOC, and matching scanner files."""
    rng = random.Random(seed)
    apache: list[str] = []
    labels: list[dict[str, object]] = []

    def add_apache(src_ip: str, method: str, uri: str, status: int, attack: str) -> None:
        second = len(apache)
        timestamp = f"13/Dec/2026:10:00:{second % 60:02d} +0000"
        user_agent = "SyntheticBrowser/1.0"
        if attack == "assessment_activity":
            user_agent = "DemoScanner/1.0"
        apache.append(
            f'{src_ip} - - [{timestamp}] "{method} {uri} HTTP/1.1" {status} '
            f'{rng.choice([180, 240, 320, 512])} "-" "{user_agent}"'
        )
        labels.append(
            {
                "source": "apache_combined.log",
                "line_number": len(apache),
                "label": attack,
                "src_ip": src_ip,
                "uri": uri,
            }
        )

    for index in range(8):
        add_apache(f"192.0.2.{20 + index}", "GET", "/", 200, "benign")
    for _ in range(4):
        add_apache(ATTACKER_IP, "GET", "/search?q=%27%20OR%201%3D1--", 500, "sqli")
    for _ in range(6):
        add_apache(SECOND_ATTACKER_IP, "POST", "/login", 401, "brute_force")
    for path in ("/.env", "/admin-old", "/backup.zip", "/phpmyadmin"):
        add_apache(ATTACKER_IP, "GET", path, 404, "404_enumeration")
    for port in ("/scan/22", "/scan/80", "/scan/443", "/scan/8080"):
        add_apache(TESTER_IP, "GET", port, 404, "assessment_activity")

    auth: list[str] = []
    for index in range(5):
        auth.append(
            f"Dec 13 10:01:{index:02d} app sshd[{4100 + index}]: Failed password "
            f"for invalid user admin from {SECOND_ATTACKER_IP} port {2200 + index} ssh2"
        )
        labels.append(
            {
                "source": "auth.log",
                "line_number": index + 1,
                "label": "brute_force",
                "src_ip": SECOND_ATTACKER_IP,
            }
        )
    auth.append(
        "Dec 13 10:02:00 app sshd[4200]: Accepted publickey for analyst from "
        "192.0.2.31 port 2222 ssh2"
    )
    labels.append(
        {"source": "auth.log", "line_number": 6, "label": "benign", "src_ip": "192.0.2.31"}
    )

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
        "site": [
            {
                "name": f"https://{TARGET_HOST}",
                "host": TARGET_HOST,
                "alerts": [
                    {
                        "pluginid": "demo-sqli-001",
                        "alert": "Synthetic SQL injection indicator",
                        "riskcode": "3",
                        "confidence": "2",
                        "cweid": "89",
                        "wascid": "19",
                        "desc": "Synthetic SQLi evidence aligned to labeled demo web requests.",
                        "solution": "Use parameterized queries.",
                        "reference": "https://example.test/synthetic-reference",
                        "instances": [
                            {
                                "uri": f"https://{TARGET_HOST}/search?q=%27%20OR%201%3D1--",
                                "method": "GET",
                                "param": "q",
                                "attack": "synthetic SQLi marker",
                                "evidence": "synthetic SQL error marker",
                            }
                        ],
                    }
                ],
            }
        ],
    }
    files = {
        "apache_combined.log": ("\n".join(apache) + "\n").encode("utf-8"),
        "auth.log": ("\n".join(auth) + "\n").encode("utf-8"),
        "ioc_list.txt": (
            "# Synthetic indicators for parser and analyst demos only\n"
            f"{ATTACKER_IP}\n{SECOND_ATTACKER_IP}\nexample.invalid\n"
        ).encode("utf-8"),
        "nmap_demo.xml": nmap,
        "zap_demo.json": (json.dumps(zap, sort_keys=True, separators=(",", ":")) + "\n").encode(
            "utf-8"
        ),
        "labels.json": (
            json.dumps(
                {"dataset": "synthetic", "seed": seed, "events": labels},
                sort_keys=True,
                indent=2,
            )
            + "\n"
        ).encode("utf-8"),
    }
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
