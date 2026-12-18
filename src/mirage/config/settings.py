"""Global runtime settings (env prefix ``MIRAGE_``)."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from mirage.config.scenario import ProtocolsCfg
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
    target_port: int = Field(8080, ge=1, le=65535)
    admin_host: str = "127.0.0.1"
    admin_port: int = Field(9090, ge=1, le=65535)
    admin_token: str = DEFAULT_ADMIN_TOKEN

    db_path: Path = Path("data/mirage.db")
    scenario_path: Path = Path("scenarios/nexacloud_finops.yaml")

    # Unset inherits the scenario; an explicit False is a deployment-wide kill switch.
    protocols_enabled: bool | None = None

    # Off-path monitoring and automatic enforcement require separate opt-ins.
    director_enabled: bool = False
    director_auto_harden: bool = False
    director_threshold: int = Field(3, ge=3, le=20)
    director_window_seconds: int = Field(60, ge=10, le=600)
    director_cooldown_seconds: int = Field(300, ge=30, le=3600)
    director_ttl_seconds: int = Field(120, ge=30, le=3600)
    director_max_sessions: int = Field(1024, ge=1, le=10_000)
    director_llm_enabled: bool = False
    director_model: str | None = Field(None, min_length=1, max_length=128)
    director_timeout_seconds: float = Field(2.0, ge=0.1, le=10)
    director_max_calls_per_session: int = Field(2, ge=0, le=20)
    director_max_calls: int = Field(50, ge=0, le=1000)
    director_token_budget: int = Field(10_000, ge=0, le=1_000_000)

    llm_enabled: bool = False
    llm_base_url: str = "https://api.openai.com/v1"
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    llm_timeout_seconds: float = Field(8.0, gt=0, le=120)
    llm_max_calls_per_session: int = Field(15, ge=0, le=10000)

    realistic_latency_enabled: bool = True
    base_latency_ms: int = Field(45, ge=0, le=60000)
    max_tarpit_delay_ms: int = Field(2500, ge=0, le=60000)

    # Request hardening limits
    max_body_bytes: int = Field(1_048_576, ge=0, le=16_777_216)
    max_url_length: int = Field(4096, ge=1, le=65536)
    body_sample_bytes: int = Field(4096, ge=0, le=65536)

    def resolve_protocols(self, cfg: ProtocolsCfg) -> ProtocolsCfg:
        enabled = cfg.enabled if self.protocols_enabled is None else self.protocols_enabled
        if enabled:
            for name, port in cfg.ports().items():
                if port in (self.target_port, self.admin_port):
                    raise ValueError(f"protocols.{name}_port conflicts with target or admin port")
        return cfg.model_copy(update={"enabled": enabled})

    @model_validator(mode="after")
    def _guard_admin_surface(self) -> Settings:
        if not self.admin_token.strip():
            raise ValueError("MIRAGE_ADMIN_TOKEN must not be blank")
        if self.admin_host not in _LOOPBACK_HOSTS and self.admin_token.strip() == DEFAULT_ADMIN_TOKEN:
            raise ValueError(
                "Refusing to bind admin console to a non-loopback address with the "
                "default MIRAGE_ADMIN_TOKEN. Set a strong token first."
            )
        if self.target_port == self.admin_port:
            raise ValueError("Target and admin surfaces must use different ports.")
        return self
