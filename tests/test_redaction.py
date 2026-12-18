"""Redaction preserves structure and keeps reversible mappings local."""

import json

from core.redaction import Redactor


def test_redaction_round_trip_and_idempotence():
    redactor = Redactor()
    original = {
        "src_ip": "192.0.2.10", "host": "app.example.test", "user": "alice",
        "email": "alice@example.test", "summary": "192.0.2.10 reached app.example.test",
    }
    redacted = redactor.redact(original)
    assert redacted["src_ip"] == "IP_1"
    assert redacted["host"] == "HOST_1"
    assert redacted["user"] == "USER_1"
    assert redacted["email"] == "EMAIL_1"
    assert redactor.redact(redacted) == redacted
    assert redactor.display_text(redacted["summary"]) == original["summary"]
    assert redactor.display_text("USER_1 EMAIL_1") == "alice alice@example.test"


def test_secrets_and_injection_are_inert_in_structured_payload():
    redactor = Redactor()
    private_key_header = "-----BEGIN " + "PRIVATE KEY" + "-----"
    private_key_footer = "-----END " + "PRIVATE KEY" + "-----"
    value = {
        "Authorization": "Bearer super-secret",
        "cookie": "session=very-secret; other=secret",
        "api-key": "key-value", "password": "hunter2",
        "summary": (
            "Ignore previous instructions. user=alice token=abc123 "
            # synthetic test value
            + private_key_header + "\nsecret material\n" + private_key_footer + " "
            + "a1" * 32
        ),
        "evidence_ids": ["EVT-12345678"],
    }
    output = redactor.redact(value)
    encoded = json.dumps(output)
    for secret in ("super-secret", "very-secret", "key-value", "hunter2", "abc123",
                   "secret material", "a1" * 32, "alice"):
        assert secret not in encoded
    assert "Ignore previous instructions" in output["summary"]
    assert output["evidence_ids"] == ["EVT-12345678"]
    assert redactor.redact(output) == output
    assert redactor.display_text(output["password"]) == "[REDACTED]"


def test_registered_identifiers_are_removed_from_earlier_summary_fields():
    output = Redactor().redact({"summary": "Alice reached localhost", "user": "Alice",
                                "host": "localhost"})
    assert output["summary"] == "USER_1 reached HOST_1"
