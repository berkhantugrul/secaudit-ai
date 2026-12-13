"""Centralized application settings loaded from environment / .env defaults."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Runtime defaults for SecAudit-AI.

    Per-request LLMConfig fields provided via API or Streamlit UI take precedence
    over these defaults, while API keys remain strictly masked via SecretStr.
    """

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    app_name: str = "SecAudit-AI"
    app_version: str = "1.0.0"

    default_llm_provider: str = Field(default="mock", alias="SECAUDIT_LLM_PROVIDER")
    default_llm_model: str = Field(default="mock-secaudit-v1", alias="SECAUDIT_LLM_MODEL")
    default_temperature: float = Field(default=0.1, alias="SECAUDIT_LLM_TEMPERATURE")

    gemini_api_key: SecretStr | None = Field(default=None, alias="GEMINI_API_KEY")
    openai_api_key: SecretStr | None = Field(default=None, alias="OPENAI_API_KEY")
    openai_compatible_api_key: SecretStr | None = Field(
        default=None, alias="OPENAI_COMPATIBLE_API_KEY"
    )

    ollama_base_url: str = Field(default="http://localhost:11434", alias="OLLAMA_BASE_URL")
    openai_compatible_base_url: str = Field(
        default="", alias="OPENAI_COMPATIBLE_BASE_URL"
    )

    api_url: str = Field(default="http://127.0.0.1:8000", alias="SECAUDIT_API_URL")
    opa_policy_path: str = Field(
        default="policies/security.rego", alias="SECAUDIT_OPA_POLICY_PATH"
    )
    opa_binary: str = Field(default="opa", alias="SECAUDIT_OPA_BINARY")
    audit_log_path: str = Field(
        default="logs/audit_trail.jsonl", alias="SECAUDIT_AUDIT_LOG_PATH"
    )
    llm_timeout_seconds: float = Field(default=45.0, alias="SECAUDIT_LLM_TIMEOUT")

    def resolve_opa_policy_path(self) -> Path:
        p = Path(self.opa_policy_path)
        return p if p.is_absolute() else BASE_DIR / p

    def resolve_audit_log_path(self) -> Path:
        p = Path(self.audit_log_path)
        return p if p.is_absolute() else BASE_DIR / p


@lru_cache
def get_settings() -> Settings:
    return Settings()
