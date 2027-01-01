import ast
import re
from pathlib import Path

from streamlit.testing.v1 import AppTest

from core.models import CorrelationState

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
        "Review evidence-backed vulnerabilities and exposures by priority; "
        "informational observations are listed separately.",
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
        "Prepare traceable PDF, JSON, and table-level CSV exports from project evidence.",
        "No projects are available. Create or import a project before generating a report.",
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
_VISUAL_MARKERS = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
_SUCCESS_CLAIMS = re.compile(r"\b(?:exploited|attack succeeded)\b", re.IGNORECASE)
_VISIBLE_COLLECTIONS = (
    "button",
    "caption",
    "checkbox",
    "code",
    "dataframe",
    "download_button",
    "error",
    "header",
    "html",
    "info",
    "json",
    "link_button",
    "markdown",
    "metric",
    "page_link",
    "radio",
    "selectbox",
    "status",
    "subheader",
    "success",
    "table",
    "text",
    "title",
    "warning",
)


def _rendered_text(app):
    rendered = []
    for collection_name in _VISIBLE_COLLECTIONS:
        for element in getattr(app, collection_name):
            value = getattr(element, "value", None)
            label = getattr(element, "label", None)
            if value is not None:
                rendered.append(str(value))
            if isinstance(label, str):
                rendered.append(label)
    return "\n".join(rendered)


def _assert_honest_render(app):
    rendered = _rendered_text(app)
    assert not _VISUAL_MARKERS.search(rendered)
    assert "gradient" not in rendered.lower()

    if _SUCCESS_CLAIMS.search(rendered):
        repository = app.session_state.get(
            "core.repository.core.models.entities.Correlation"
        )
        correlations = repository.list() if repository is not None else []
        assert any(
            item.state == CorrelationState.CONFIRMED and item.analyst_approved
            for item in correlations
        )


def _smoke_all_pages(app):
    for page_file, title, _purpose, _next_step in PAGES:
        app.switch_page(page_file).run(timeout=15)
        assert not app.exception, (page_file, [item.message for item in app.exception])
        assert [element.value for element in app.title] == [title]
        markdown = [element.value for element in app.markdown]
        assert any(DATA_BANNER in value for value in markdown)
        assert any(SAFETY_BANNER in value for value in markdown)
        if title == "AI Agents":
            assert any(item.value.startswith("AI is off.") for item in app.info)
        _assert_honest_render(app)


def test_every_navigation_page_renders_without_exceptions():
    assert len(PAGES) == 15
    app = AppTest.from_file("../app.py").run(timeout=10)
    assert not app.exception

    for page_file, title, purpose, next_step in PAGES:
        app.switch_page(page_file).run(timeout=15)
        assert not app.exception, (page_file, [item.message for item in app.exception])
        assert [element.value for element in app.title] == [title]
        captions = [element.value for element in app.caption]
        markdown = [element.value for element in app.markdown]
        assert purpose in captions
        assert next_step in captions
        assert any(DATA_BANNER in value for value in markdown)
        assert any(SAFETY_BANNER in value for value in markdown)
        _assert_honest_render(app)
        if title == "Projects":
            assert len(app.download_button) == 1
            assert any("No project import history exists." in caption for caption in captions)


def test_every_navigation_page_renders_with_demo_data():
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    app.button(key="projects-load-demo").click().run(timeout=20)
    assert not app.exception
    assert any("Loaded clearly labeled synthetic demo data" in item.value for item in app.success)

    _smoke_all_pages(app)


def test_every_navigation_page_renders_after_invalid_bundle_error():
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    app.button(key="projects-load-demo").click().run(timeout=20)
    assert not app.exception

    app.file_uploader(key="bundle-upload").upload("invalid.json", b"not a project bundle").run(
        timeout=10
    )
    app.button(key="bundle-import").click().run(timeout=15)
    assert not app.exception
    assert any("Bundle was not imported" in item.value for item in app.error)

    _smoke_all_pages(app)


def test_unlock_defaults_to_overview_and_every_page_remains_navigable():
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.secrets["APP_PASSCODE"] = "test-passcode"
    app.run(timeout=10)
    assert [element.value for element in app.title] == ["Passcode required"]

    app.text_input[0].set_value("test-passcode")
    app.form_submit_button[0].click().run(timeout=10)

    assert not app.exception
    assert [element.value for element in app.title] == ["Overview"]
    fallback_labels = {link.label for link in app.get("page_link")}
    assert {
        "Projects",
        "Assets",
        "Pentest",
        "Vulnerabilities",
        "SOC Logs",
        "Detections",
        "Alerts",
        "Incidents",
        "MITRE",
        "Red-to-Blue",
        "AI Agents",
        "Reports",
        "Settings",
        "Audit Log",
    }.issubset(fallback_labels)

    for page_file, title, _purpose, _next_step in PAGES:
        app.switch_page(page_file).run(timeout=10)
        assert not app.exception, (page_file, [item.message for item in app.exception])
        assert [element.value for element in app.title] == [title]


def test_all_registered_pages_have_unique_explicit_url_paths():
    app_source = Path(__file__).parents[1] / "app.py"
    tree = ast.parse(app_source.read_text(encoding="utf-8"))
    page_calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "st"
        and node.func.attr == "Page"
    ]
    url_paths = [
        keyword.value.value
        for node in page_calls
        for keyword in node.keywords
        if keyword.arg == "url_path"
        and isinstance(keyword.value, ast.Constant)
        and isinstance(keyword.value.value, str)
    ]

    assert len(page_calls) == len(PAGES) == 15
    assert len(url_paths) == 15
    assert len(set(url_paths)) == 15
    assert url_paths[0] == "overview"
