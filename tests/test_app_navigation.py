from streamlit.testing.v1 import AppTest

PAGES = [
    (
        "ui/pages/overview.py",
        "Overview",
        "Review the selected project and its next readiness step.",
    ),
    (
        "ui/pages/projects.py",
        "Projects",
        "Manage projects that group authorized assets and evidence.",
    ),
    (
        "ui/pages/assets.py",
        "Assets",
        "Track systems authorized for assessment and their criticality.",
    ),
    (
        "ui/pages/pentest.py",
        "Pentest",
        "Import results from an authorized Nmap or ZAP assessment.",
    ),
    (
        "ui/pages/vulnerabilities.py",
        "Vulnerabilities",
        "Review normalized vulnerability findings and remediation priority.",
    ),
    (
        "ui/pages/soc_logs.py",
        "SOC Logs",
        "Normalize security logs for rule-based investigation.",
    ),
    (
        "ui/pages/detections.py",
        "Detections",
        "Run deterministic rules against normalized events.",
    ),
    (
        "ui/pages/alerts.py",
        "Alerts",
        "Triage evidence-linked alerts produced by detections.",
    ),
    (
        "ui/pages/incidents.py",
        "Incidents",
        "Group related alerts into a reviewable incident timeline.",
    ),
    (
        "ui/pages/mitre.py",
        "MITRE",
        "Map findings and alerts to ATT&CK techniques.",
    ),
    (
        "ui/pages/red_to_blue.py",
        "Red-to-Blue",
        "Compare assessment findings with asset-bound SOC evidence.",
    ),
    (
        "ui/pages/ai_agents.py",
        "AI Agents",
        "Request optional analysis grounded in imported evidence.",
    ),
    (
        "ui/pages/reports.py",
        "Reports",
        "Export a traceable summary of project security evidence.",
    ),
    (
        "ui/pages/settings.py",
        "Settings",
        "Review settings used by this local workspace.",
    ),
]
DATA_BANNER = "Data is not saved on the server. Export your project bundle."
SAFETY_BANNER = "Use synthetic or sanitized data only."


def test_every_navigation_page_renders_without_exceptions():
    assert len(PAGES) == 14
    app = AppTest.from_file("../app.py").run()
    assert not app.exception

    for page_file, title, purpose in PAGES:
        app.switch_page(page_file).run()
        assert not app.exception
        assert [element.value for element in app.title] == [title]
        captions = [element.value for element in app.caption]
        assert purpose in captions
        assert DATA_BANNER in captions
        assert SAFETY_BANNER in captions
