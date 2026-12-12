from ui.components import empty_state as render_empty_state
from ui.components import page_header


def render_page(title: str, purpose: str, empty_state: str) -> None:
    page_header(title, purpose)
    render_empty_state(empty_state)
