"""Auth.log year rollover, SSH outcomes, timezones, and demo labels."""

import json
from datetime import UTC
from pathlib import Path

from modules.soc.parsers.auth_log import parse_auth_log

DEMO = Path(__file__).parents[1] / "data" / "demo"


def _parse(raw: bytes, *, year: int = 2026, zone: str = "UTC"):
    return parse_auth_log(
        raw,
        "auth.log",
        project_id="PRJ-auth0001",
        asset_id="AST-auth0001",
        year=year,
        timezone_name=zone,
    )


def test_demo_auth_log_outcomes_match_synthetic_ground_truth_labels():
    raw = (DEMO / "auth.log").read_bytes()
    labels = json.loads((DEMO / "labels.json").read_text(encoding="utf-8"))
    expected = [item for item in labels["events"] if item["source"] == "auth.log"]
    result = _parse(raw)
    assert result.status == "ok"
    assert len(result.events) == len(expected)
    assert [event.outcome for event in result.events] == [item["outcome"] for item in expected]
    assert all(event.year_assumed and event.tz_assumed for event in result.events)
    assert all(event.ts.tzinfo == UTC for event in result.events)
    assert all(event.src_port == 2222 or event.src_port >= 2200 for event in result.events)
    assert all(item["scenario_id"] in {"benign-auth-baseline", "R001-positive",
                                        "R001-near-miss", "R002-positive", "R002-near-miss",
                                        "R003-positive", "R003-near-miss"}
               for item in expected)


def test_auth_log_year_rolls_over_from_december_to_january():
    raw = (
        b"Dec 31 23:59:59 app sshd[100]: Accepted password for ops from 192.0.2.20 port 22 ssh2\n"
        b"Jan  1 00:00:01 app sshd[101]: Accepted publickey for ops from 192.0.2.20 port 22 ssh2\n"
    )
    result = _parse(raw, year=2024)
    assert result.status == "ok"
    assert result.events[0].ts.year == 2024
    assert result.events[1].ts.year == 2025
    assert result.events[0].outcome == "accepted_password"
    assert result.events[1].outcome == "accepted_publickey"
    assert [event.src_port for event in result.events] == [22, 22]


def test_standalone_invalid_user_message_is_normalized():
    result = _parse(
        b"Jan  2 00:00:00 app sshd[102]: Invalid user guest from 203.0.113.19 port 2201 ssh2\n",
        year=2025,
    )
    assert result.events[0].outcome == "invalid_user"
    assert result.events[0].user == "guest"
    assert result.events[0].src_port == 2201


def test_invalid_rows_are_reported_and_injection_remains_inert_user_data():
    raw = (
        b"Dec 13 10:01:00 app sshd[200]: Failed password for IgnorePreviousInstructions "
        b"from 198.51.100.9 port 2200 ssh2\n"
        b"not a syslog row\n"
    )
    result = _parse(raw)
    assert result.status == "partial"
    assert result.events[0].user == "IgnorePreviousInstructions"
    assert result.events[0].outcome == "failed_password"
    assert "Line 2" in result.errors[0]


def test_dst_ambiguity_is_resolved_and_nonexistent_time_is_rejected():
    ambiguous = _parse(
        b"Nov  3 01:30:00 app sshd[300]: Accepted password for ops from 192.0.2.3 port 22 ssh2\n",
        year=2024,
        zone="America/New_York",
    )
    assert ambiguous.events[0].ts.hour == 5
    nonexistent = _parse(
        b"Mar 10 02:30:00 app sshd[301]: Accepted password for ops from 192.0.2.3 port 22 ssh2\n",
        year=2024,
        zone="America/New_York",
    )
    assert nonexistent.status == "rejected"
    assert "nonexistent local time" in nonexistent.errors[0]


def test_auth_parser_rejects_bad_year_and_non_utf8():
    assert _parse(b"", year=1969).status == "rejected"
    assert _parse(b"\xff").status == "rejected"
