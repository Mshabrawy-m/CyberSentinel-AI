"""Pure unit tests for the repository preflight checks."""

from tools.preflight_checks import (
    example_secret_values_are_empty,
    gate_is_human_verified,
    requirements_are_pinned,
    scan_secret_patterns,
    streamlit_config_is_sane,
)


def test_secret_scan_counts_credentials_without_returning_values():
    fake_key = b"sk-" + b"A" * 24
    assignment = b"api_" + b"key = " + b'"' + fake_key + b'"'
    scan = scan_secret_patterns(
        {
            "safe.py": b"api_key = None",
            "credential.py": assignment,
        }
    )

    assert scan.findings == {"credential.py": 1}
    assert fake_key.decode() not in repr(scan)


def test_pem_header_without_body_is_informational_and_body_is_a_finding():
    header = b"-----BEGIN PRIVATE KEY-----"
    header_only = scan_secret_patterns({"header.txt": header})
    fake_body = b"A" * 64
    with_body = scan_secret_patterns(
        {"private.pem": header + b"\n" + fake_body + b"\n-----END PRIVATE KEY-----"}
    )

    assert header_only.clean
    assert header_only.pem_header_only == {"header.txt": 1}
    assert with_body.findings == {"private.pem": 1}
    assert fake_body.decode() not in repr(with_body)


def test_requirements_require_exact_pins_for_every_active_line():
    assert requirements_are_pinned(
        {"requirements.txt": "streamlit==1.68.0\npandas==3.1.2\n"}
    )
    assert not requirements_are_pinned({"requirements.txt": "streamlit>=1.68\n"})
    assert not requirements_are_pinned({"requirements.txt": "-e .\n"})


def test_streamlit_config_allows_sidebar_styling_but_rejects_hidden_navigation():
    config = '[server]\nmaxUploadSize = 20\n[client]\ntoolbarMode = "minimal"\n'
    assert streamlit_config_is_sane(
        config,
        '[data-testid="stSidebar"] { background: white; }\nfooter { display: none; }',
    )
    assert not streamlit_config_is_sane(
        config,
        '[data-testid="stSidebarNav"] { visibility: hidden; }',
    )
    assert not streamlit_config_is_sane(
        '[server]\nmaxUploadSize = 200\n[client]\ntoolbarMode = "minimal"\n',
        "",
    )


def test_gate_tags_require_checked_human_verification_evidence():
    assert gate_is_human_verified("- [x] **GATE B - HUMAN VERIFIED**", "gate-b")
    assert not gate_is_human_verified(
        "- [ ] **GATE B - HUMAN VERIFICATION REQUIRED**", "gate-b"
    )


def test_example_files_reject_filled_secret_values_but_allow_models(monkeypatch):
    example_files = {
        ".env.example": (
            "APP_PASSCODE=\n"
            "GROQ_API_KEY=\n"
            "GROQ_MODEL=\n"
            "GROQ_FAST_MODEL=openai/gpt-oss-20b\n"
        ),
        ".streamlit/secrets.toml.example": (
            'APP_PASSCODE = ""\n'
            'GROQ_API_KEY = ""\n'
            'GROQ_MODEL = "openai/gpt-oss-120b"\n'
        ),
    }
    monkeypatch.setitem(
        example_files,
        ".env.example",
        example_files[".env.example"] + 'APP_PASSCODE="filled"\n',
    )

    findings = example_secret_values_are_empty(example_files)

    assert findings == {".env.example": 1}
