from streamlit.testing.v1 import AppTest

PAGES = [
    (
        "ui/pages/overview.py",
        "Overview",
        "Check what evidence is available, what remains missing, and where visibility is limited.",
        "No project exists. Create a project and define its authorized assets to begin.",
    ),
    (
        "ui/pages/projects.py",
        "Projects",
        "Manage projects that group authorized assets and evidence.",
        "No project exists. Create a project to define the assessment boundary.",
    ),
    (
        "ui/pages/assets.py",
        "Assets",
        "Track systems authorized for assessment and their criticality.",
        "No project exists. Create a project before registering an asset.",
    ),
    (
        "ui/pages/pentest.py",
        "Pentest",
        "Import authorized Nmap or ZAP findings and bind each report to an asset.",
        "No project exists. Create a project before importing assessment evidence.",
    ),
    (
        "ui/pages/vulnerabilities.py",
        "Vulnerabilities",
        "Review evidence-backed vulnerabilities and exposures by priority.",
        "No findings are available. Import an assessment report or load the "
        "synthetic demo dataset from Projects.",
    ),
    (
        "ui/pages/soc_logs.py",
        "SOC Logs",
        "Normalize security logs and bind each source to one project asset.",
        "No project exists. Create a project before importing security logs.",
    ),
    (
        "ui/pages/detections.py",
        "Detections",
        "Run deterministic rules against normalized events and inspect the evidence windows.",
        "No project is available. Create a project and bind a normalized log source.",
    ),
    (
        "ui/pages/alerts.py",
        "Alerts",
        "Triage deterministic rule alerts and group related activity by source and asset.",
        "No alerts are available. Import logs and run the deterministic detection rules.",
    ),
    (
        "ui/pages/incidents.py",
        "Incidents",
        "Group related alerts into a reviewable incident timeline.",
        "No incident is open. Review alerts and group related activity into an incident.",
    ),
    (
        "ui/pages/mitre.py",
        "MITRE",
        "Map findings and alerts to ATT&CK techniques.",
        "No techniques are mapped. Run detections or import findings, then review "
        "their ATT&CK mappings.",
    ),
    (
        "ui/pages/red_to_blue.py",
        "Red-to-Blue",
        "Compare assessment findings with asset-bound SOC evidence.",
        "No correlation can be assessed. Import a finding and bind its asset's log source.",
    ),
    (
        "ui/pages/ai_agents.py",
        "AI Agents",
        "Run optional analysis on redacted, project-scoped evidence; analyst review is required.",
        "No project data is available. Load or import evidence before requesting analysis.",
    ),
    (
        "ui/pages/reports.py",
        "Reports",
        "Prepare traceable exports from deterministic project evidence.",
        "No accepted or edited AI section is available for report inclusion. "
        "Review an agent output first.",
    ),
    (
        "ui/pages/settings.py",
        "Settings",
        "Review settings used by this local workspace.",
        "No project settings are available. Create a project before setting its scope.",
    ),
    (
        "ui/pages/audit_log.py",
        "Audit Log",
        "Review who changed project records and when those actions occurred.",
        "No audit entries exist. Create a project or import evidence to start the record.",
    ),
]
DATA_BANNER = "Data is not saved on the server. Export your project bundle."
SAFETY_BANNER = "Use synthetic or sanitized data only."


def test_every_navigation_page_renders_without_exceptions():
    assert len(PAGES) == 15
    app = AppTest.from_file("../app.py").run(timeout=10)
    assert not app.exception

    for page_file, title, purpose, next_step in PAGES:
        app.switch_page(page_file).run(timeout=10)
        assert not app.exception
        assert [element.value for element in app.title] == [title]
        captions = [element.value for element in app.caption]
        assert purpose in captions
        assert next_step in captions
        assert DATA_BANNER in captions
        assert SAFETY_BANNER in captions
        if title == "Projects":
            assert len(app.download_button) == 1
            assert any("No project import history exists." in caption for caption in captions)
