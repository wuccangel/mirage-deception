"""Global runtime settings (env prefix ``MIRAGE_``)."""

from __future__ import annotations

from pathlib import Path

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from mirage.core.types import DeploymentMode

DEFAULT_ADMIN_TOKEN = "change-me-in-production"
_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="MIRAGE_", env_file=".env", extra="ignore", case_sensitive=False
    )

    mode: DeploymentMode = DeploymentMode.STANDALONE
    upstream_url: str = "http://127.0.0.1:8000"

    target_host: str = "0.0.0.0"
    target_port: int = 8080
    admin_host: str = "127.0.0.1"
    admin_port: int = 9090
    admin_token: str = DEFAULT_ADMIN_TOKEN

    db_path: Path = Path("data/mirage.db")
    scenario_path: Path = Path("scenarios/nexacloud_finops.yaml")

    llm_enabled: bool = False
    llm_base_url: str = "https://api.openai.com/v1"
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    llm_timeout_seconds: float = 8.0
    llm_max_calls_per_session: int = 15

    realistic_latency_enabled: bool = True
    base_latency_ms: int = 45
    max_tarpit_delay_ms: int = 2500

    # Request hardening limits
    max_body_bytes: int = 1_048_576
    max_url_length: int = 4096
    body_sample_bytes: int = 4096

    @model_validator(mode="after")
    def _guard_admin_surface(self) -> Settings:
        if self.admin_host not in _LOOPBACK_HOSTS and self.admin_token == DEFAULT_ADMIN_TOKEN:
            raise ValueError(
                "Refusing to bind admin console to a non-loopback address with the "
                "default MIRAGE_ADMIN_TOKEN. Set a strong token first."
            )
        if self.target_port == self.admin_port and self.target_host == self.admin_host:
            raise ValueError("Target and admin surfaces must use different ports.")
        return self
