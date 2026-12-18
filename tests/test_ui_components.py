"""AppTest smoke coverage for the development-only UI component gallery."""

from streamlit.testing.v1 import AppTest


def test_component_gallery_renders_each_component_state() -> None:
    gallery = AppTest.from_file("../tools/ui_gallery.py").run()

    assert not gallery.exception
    assert [title.value for title in gallery.title] == [
        "UI component gallery",
        "Placeholder page title",
    ]
    assert sum("-badge[" in markdown.value for markdown in gallery.markdown) == 9
    assert len(gallery.metric) == 3
    assert len(gallery.dataframe) == 1
    assert gallery.dataframe[0].value.iloc[0]["id"] == "FND-1a2b3c4d"
    assert gallery.button[0].disabled
    assert any("EV-1a2b3c4d" in markdown.value for markdown in gallery.markdown)
    captions = [caption.value for caption in gallery.caption]
    assert "Deterministic · rule R004 v1" in captions
    assert any(
        "AI-generated" in markdown.value and "needs review" in markdown.value
        for markdown in gallery.markdown
    )
