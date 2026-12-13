from streamlit.testing.v1 import AppTest

PAGES = [
    (
        "ui/pages/overview.py",
        "Overview",
        "Review the selected project and its next readiness step.",
        "No project is selected. Create a project to define the assessment boundary.",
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
        "Import results from an authorized Nmap or ZAP assessment.",
        "No assessment report is loaded. Import an authorized Nmap XML or ZAP report, "
        "then map it to an asset.",
    ),
    (
        "ui/pages/vulnerabilities.py",
        "Vulnerabilities",
        "Review normalized vulnerability findings and remediation priority.",
        "No findings are available. Import an assessment report to extract "
        "evidence-backed findings.",
    ),
    (
        "ui/pages/soc_logs.py",
        "SOC Logs",
        "Normalize security logs for rule-based investigation.",
        "No log source is bound to an asset. Import a web server log and pick this asset.",
    ),
    (
        "ui/pages/detections.py",
        "Detections",
        "Run deterministic rules against normalized events.",
        "No normalized events are available. Import a supported log source before "
        "evaluating the rules.",
    ),
    (
        "ui/pages/alerts.py",
        "Alerts",
        "Triage evidence-linked alerts produced by detections.",
        "No alerts are available. Import security logs and run the deterministic detection rules.",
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
        "Request optional analysis grounded in imported evidence.",
        "No analysis run exists. Select an evidence-backed finding or alert before "
        "requesting an AI review.",
    ),
    (
        "ui/pages/reports.py",
        "Reports",
        "Export a traceable summary of project security evidence.",
        "No report can be generated. Select a project with findings or alerts before "
        "preparing an export.",
    ),
    (
        "ui/pages/settings.py",
        "Settings",
        "Review settings used by this local workspace.",
        "No project settings are available. Create a project before setting its scope.",
    ),
]
DATA_BANNER = "Data is not saved on the server. Export your project bundle."
SAFETY_BANNER = "Use synthetic or sanitized data only."


def test_every_navigation_page_renders_without_exceptions():
    assert len(PAGES) == 14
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
