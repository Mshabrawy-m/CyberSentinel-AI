"""Configuration for the optional Groq integration."""

from collections.abc import Mapping

from pydantic import BaseModel, ConfigDict, SecretStr


class AIConfiguration(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    api_key: SecretStr = SecretStr("")
    model_main: str = ""
    model_fast: str = ""

    @property
    def key_configured(self) -> bool:
        return bool(self.api_key.get_secret_value().strip())

    @property
    def models_configured(self) -> bool:
        return bool(self.model_main.strip() and self.model_fast.strip())

    @classmethod
    def from_secrets(
        cls,
        secrets: Mapping[str, object],
        *,
        environment_key: str = "",
        environment_model_main: str = "",
        environment_model_fast: str = "",
    ):
        def text(key: str) -> str:
            value = secrets.get(key, "")
            return value.strip() if isinstance(value, str) else ""

        return cls(
            api_key=SecretStr(text("GROQ_API_KEY") or environment_key.strip()),
            model_main=text("GROQ_MODEL_MAIN") or environment_model_main.strip(),
            model_fast=text("GROQ_MODEL_FAST") or environment_model_fast.strip(),
        )
