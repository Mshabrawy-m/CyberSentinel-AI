"""Streamlit session-state adapter for per-user in-memory repositories."""

import os
from typing import TYPE_CHECKING

import streamlit as st
from pydantic import BaseModel
from streamlit.errors import StreamlitSecretNotFoundError

from core.redaction import Redactor
from core.repositories.in_memory import InMemoryRepository
from integrations.llm.config import AIConfiguration

if TYPE_CHECKING:
    from integrations.llm import AIClient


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


def ai_enabled() -> bool:
    return st.session_state.get("ai.consent", False) is True


def set_ai_consent(consent: bool) -> None:
    st.session_state["ai.consent"] = consent is True


def ai_configuration() -> AIConfiguration:
    try:
        return AIConfiguration.from_secrets(
            st.secrets,
            environment_key=os.environ.get("GROQ_API_KEY", ""),
            environment_model_main=os.environ.get("GROQ_MODEL_MAIN", ""),
            environment_model_fast=os.environ.get("GROQ_MODEL_FAST", ""),
        )
    except StreamlitSecretNotFoundError:
        return AIConfiguration.from_secrets(
            {},
            environment_key=os.environ.get("GROQ_API_KEY", ""),
            environment_model_main=os.environ.get("GROQ_MODEL_MAIN", ""),
            environment_model_fast=os.environ.get("GROQ_MODEL_FAST", ""),
        )


def live_ai_client() -> "AIClient | None":
    """Create a live client only after consent and configuration checks."""
    from integrations.llm import AIClient, GroqProvider

    config = ai_configuration()
    if not ai_enabled() or not config.key_configured or not config.models_configured:
        return None
    return AIClient(GroqProvider(config.api_key.get_secret_value()), session_redactor())
