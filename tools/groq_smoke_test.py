"""Make one small structured-output request to each configured Groq model."""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping

import streamlit as st
from streamlit.errors import StreamlitSecretNotFoundError

from integrations.llm.config import AIConfiguration
from integrations.llm.connection import (
    ConnectionCheck,
    check_groq_connection,
    format_connection_check,
)


def _configuration() -> AIConfiguration:
    try:
        secrets: Mapping[str, object] = st.secrets
    except StreamlitSecretNotFoundError:
        secrets = {}
    return AIConfiguration.from_secrets(
        secrets,
        environment_key=os.environ.get("GROQ_API_KEY", ""),
        environment_model_main=os.environ.get("GROQ_MODEL_MAIN", ""),
        environment_model_fast=os.environ.get("GROQ_MODEL_FAST", ""),
    )


def main() -> int:
    configuration = _configuration()
    checks: list[ConnectionCheck] = []
    for model in (configuration.model_main, configuration.model_fast):
        if configuration.key_configured and model:
            result = check_groq_connection(configuration, model=model)
        else:
            result = ConnectionCheck(
                model=model,
                latency_ms=0,
                token_usage=None,
                structured_output_validated=False,
                passed=False,
                failure_reason=(
                    "key_not_configured"
                    if not configuration.key_configured
                    else "model_not_configured"
                ),
            )
        print(format_connection_check(
            result, configured_secret=configuration.api_key.get_secret_value()
        ))
        checks.append(result)
    return 0 if checks and all(item.passed for item in checks) else 1


if __name__ == "__main__":
    sys.exit(main())
