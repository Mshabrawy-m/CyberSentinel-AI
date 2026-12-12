"""Streamlit session-state adapter for per-user in-memory repositories."""

import streamlit as st
from pydantic import BaseModel

from core.repositories.in_memory import InMemoryRepository


def session_repository[ModelT: BaseModel](model_type: type[ModelT]) -> InMemoryRepository[ModelT]:
    """Return the current Streamlit session's repository for ``model_type``."""
    key = f"core.repository.{model_type.__module__}.{model_type.__qualname__}"
    if key not in st.session_state:
        st.session_state[key] = InMemoryRepository(model_type)
    return st.session_state[key]
