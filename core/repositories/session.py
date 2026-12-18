"""Streamlit session-state adapter for per-user in-memory repositories."""

import streamlit as st
from pydantic import BaseModel

from core.redaction import Redactor
from core.repositories.in_memory import InMemoryRepository


def session_repository[ModelT: BaseModel](model_type: type[ModelT]) -> InMemoryRepository[ModelT]:
    """Return the current Streamlit session's repository for ``model_type``."""
    key = f"core.repository.{model_type.__module__}.{model_type.__qualname__}"
    if key not in st.session_state:
        st.session_state[key] = InMemoryRepository(model_type)
    return st.session_state[key]


def session_value(key: str, default: object = None) -> object:
    """Read a per-session value through the session-state adapter."""
    return st.session_state.get(key, default)


def set_session_value(key: str, value: object) -> None:
    """Write a per-session value through the session-state adapter."""
    st.session_state[key] = value


def session_redactor() -> Redactor:
    """Keep the reversible map in this user's session only."""
    key = "security.redactor"
    if key not in st.session_state:
        st.session_state[key] = Redactor()
    return st.session_state[key]
