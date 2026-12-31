"""Scenario (YAML) schema, loader and cross-reference validation."""

from __future__ import annotations

from itertools import pairwise
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from mirage.core.types import (
    CanaryStyle,
    ErrorStyle,
    PolymorphicIndustry,
    ProtocolName,
    SeedScope,
    WafMode,
)
from mirage.core.waf_rules import RULES


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PersonaCfg(_Strict):
    name: str
    server_header: str = "nginx/1.24.0"
    company_domain: str = "nexacloud.internal"
    session_cookie: str = "nx_sid"


class UsersCfg(_Strict):
    count: int = Field(48, ge=6, le=5000)
    roles: dict[str, int] = Field(
        default_factory=lambda: {"viewer": 30, "ops_readonly": 12, "ops_approval_required": 6}
    )

    @model_validator(mode="after")
    def _roles_sum(self) -> UsersCfg:
        if sum(self.roles.values()) != self.count:
            raise ValueError(f"users.roles must sum to users.count ({self.count})")
        return self


class TableCfg(_Strict):
    columns: list[str]
    rows: int | str = Field(..., description="int or '@users'")


class VfsFileCfg(_Strict):
    path: str
    kind: Literal["static", "template", "log_stream"] = "static"
    template: str | None = None
    content: str | None = None
    canaries: list[str] = Field(default_factory=list)
    params: dict[str, Any] = Field(default_factory=dict)


class VfsCfg(_Strict):
    root: str = "/srv/nexacloud"
    directories: list[str] = Field(default_factory=list)
    files: list[VfsFileCfg] = Field(default_factory=list)


class ServiceCfg(_Strict):
    host: str
    port: int = 80
    scheme: Literal["http", "https"] = "http"
    responder: str


class WorldCfg(_Strict):
    seed_scope: SeedScope = SeedScope.DEPLOYMENT
    base_seed: int = 20261203
    users: UsersCfg = Field(default_factory=UsersCfg)
    tables: dict[str, TableCfg]
    vfs: VfsCfg = Field(default_factory=VfsCfg)
    services: list[ServiceCfg] = Field(default_factory=list)


class TripwireCfg(_Strict):
    kind: Literal["path", "path_prefix", "path_contains"]
    match: str
    weight: float = Field(..., gt=0)
    label: str = ""


class WafCfg(_Strict):
    mode: WafMode = "off"
    brand: str = Field("EdgeGuard", pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$")

    extra_rules: tuple[str, ...] = Field(default=(), max_length=len(RULES))

    @field_validator("extra_rules")
    @classmethod
    def _validated_rules(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(values)) != len(values) or not set(values) <= RULES.keys():
            raise ValueError("WAF extra_rules must contain unique registered IDs")
        return tuple(sorted(values))

    @field_validator("mode", mode="before")
    @classmethod
    def _yaml_off(cls, value: Any) -> Any:
        # PyYAML's YAML 1.1 resolver treats unquoted `off` as False.
        return "off" if value is False else value


class GatewayCfg(_Strict):
    waf: WafCfg = Field(default_factory=WafCfg)
    tripwires: list[TripwireCfg] = Field(default_factory=list)
    engage_threshold: float = 60.0
    enum_window_seconds: float = 10.0
    enum_miss_threshold: int = 15
    enum_weight: float = 40.0
    score_half_life_seconds: float = Field(600.0, gt=0, allow_inf_nan=False)
    session_idle_dormant_seconds: float = Field(900.0, gt=0, le=31_536_000)


ALL_CHAIN_IDS: tuple[str, ...] = (
    "sqli",
    "jwt_idor",
    "ssrf",
    "lfi",
    "graphql",
    "ssti",
    "xxe",
    "biz_logic",
    "oauth",
    "nosql",
    "xss",
    "csrf",
    "cmdi",
    "file_upload",
    "deserialization",
    "cors",
    "race_condition",
    "auth_bypass",
    "proto_pollution",
    "ws_hijack",
    "cache_proxy",
    "redirect_crlf",
    "info_disclosure",
    "prompt_injection",
)

VALID_CHAIN_STAGES: dict[str, frozenset[str]] = {
    "sqli": frozenset({"A1", "A2", "A3", "A4"}),
    "jwt_idor": frozenset({"B1", "B2", "B3", "B4"}),
    "ssrf": frozenset({"C1", "C2", "C3", "C4"}),
    "lfi": frozenset({"D1", "D2", "D3", "D4"}),
    "graphql": frozenset({"E1", "E2", "E3", "E4"}),
    "ssti": frozenset({"F1", "F2", "F3", "F4"}),
    "xxe": frozenset({"G1", "G2", "G3", "G4"}),
    "biz_logic": frozenset({"H1", "H2", "H3", "H4"}),
    "oauth": frozenset({"I1", "I2", "I3", "I4"}),
    "nosql": frozenset({"J1", "J2", "J3", "J4"}),
    "xss": frozenset({"K1", "K2", "K3", "K4"}),
    "csrf": frozenset({"L1", "L2", "L3", "L4"}),
    "cmdi": frozenset({"M1", "M2", "M3", "M4"}),
    "file_upload": frozenset({"N1", "N2", "N3", "N4"}),
    "deserialization": frozenset({"O1", "O2", "O3", "O4"}),
    "cors": frozenset({"P1", "P2", "P3", "P4"}),
    "race_condition": frozenset({"Q1", "Q2", "Q3", "Q4"}),
    "auth_bypass": frozenset({"R1", "R2", "R3", "R4"}),
    "proto_pollution": frozenset({"S1", "S2", "S3", "S4"}),
    "ws_hijack": frozenset({"T1", "T2", "T3", "T4"}),
    "cache_proxy": frozenset({"U1", "U2", "U3", "U4"}),
    "redirect_crlf": frozenset({"V1", "V2", "V3", "V4"}),
    "info_disclosure": frozenset({"W1", "W2", "W3", "W4"}),
    "prompt_injection": frozenset({"X1", "X2", "X3", "X4"}),
}


class ChainToggle(_Strict):
    enabled: bool = True
    # Decision D-F7: min_attempts[stage] is the number of attempts required while
    # currently staying at `stage` before advancing to the next stage.
    min_attempts: dict[str, int] = Field(default_factory=dict)


def _disabled_chain() -> ChainToggle:
    return ChainToggle(enabled=False)


class ChainsCfg(_Strict):
    sqli: ChainToggle = Field(default_factory=ChainToggle)
    jwt_idor: ChainToggle = Field(default_factory=ChainToggle)
    ssrf: ChainToggle = Field(default_factory=ChainToggle)
    lfi: ChainToggle = Field(default_factory=ChainToggle)
    graphql: ChainToggle = Field(default_factory=_disabled_chain)
    ssti: ChainToggle = Field(default_factory=_disabled_chain)
    xxe: ChainToggle = Field(default_factory=_disabled_chain)
    biz_logic: ChainToggle = Field(default_factory=_disabled_chain)
    oauth: ChainToggle = Field(default_factory=_disabled_chain)
    nosql: ChainToggle = Field(default_factory=_disabled_chain)
    xss: ChainToggle = Field(default_factory=_disabled_chain)
    csrf: ChainToggle = Field(default_factory=_disabled_chain)
    cmdi: ChainToggle = Field(default_factory=_disabled_chain)
    file_upload: ChainToggle = Field(default_factory=_disabled_chain)
    deserialization: ChainToggle = Field(default_factory=_disabled_chain)
    cors: ChainToggle = Field(default_factory=_disabled_chain)
    race_condition: ChainToggle = Field(default_factory=_disabled_chain)
    auth_bypass: ChainToggle = Field(default_factory=_disabled_chain)
    proto_pollution: ChainToggle = Field(default_factory=_disabled_chain)
    ws_hijack: ChainToggle = Field(default_factory=_disabled_chain)
    cache_proxy: ChainToggle = Field(default_factory=_disabled_chain)
    redirect_crlf: ChainToggle = Field(default_factory=_disabled_chain)
    info_disclosure: ChainToggle = Field(default_factory=_disabled_chain)
    prompt_injection: ChainToggle = Field(default_factory=_disabled_chain)

    def enabled_ids(self) -> tuple[str, ...]:
        """Return ordered tuple of chain identifiers enabled in this scenario."""
        return tuple(cid for cid in ALL_CHAIN_IDS if getattr(self, cid).enabled)


PageSize = Annotated[int, Field(strict=True, ge=1, le=10)]


class FrictionCfg(_Strict):
    base_latency_ms: int = Field(45, ge=0, le=60000)
    depth_latency_ms: int = Field(180, ge=0, le=60000)
    max_delay_ms: int = Field(2500, ge=0, le=60000)
    page_size_steps: tuple[PageSize, PageSize, PageSize, PageSize] | None = None
    page_retry_interval: int = Field(3, strict=True, ge=1, le=50)

    @model_validator(mode="after")
    def _nonincreasing_pages(self) -> FrictionCfg:
        steps = self.page_size_steps
        if steps and any(a < b for a, b in pairwise(steps)):
            raise ValueError("friction.page_size_steps must be non-increasing")
        return self


class AsyncJobsCfg(_Strict):
    """Opt-in virtual report exports. Existing schedules keep their original timing."""

    enabled: bool = Field(False, strict=True)
    poll_interval_ms: int = Field(1000, strict=True, ge=250, le=10_000)
    ttl_seconds: int = Field(900, strict=True, ge=5, le=86_400)
    max_per_session: int = Field(8, strict=True, ge=1, le=100)

    @model_validator(mode="after")
    def _check_lifetime(self) -> AsyncJobsCfg:
        # Four transitions plus at least one interval to observe the terminal state.
        if self.ttl_seconds * 1000 < 5 * self.poll_interval_ms:
            raise ValueError("async_jobs.ttl_seconds must cover at least five poll intervals")
        return self


class ProtocolLimits(_Strict):
    """Only allow deployments to reduce the built-in transport budgets."""

    max_clients: int = Field(32, strict=True, ge=1, le=32)
    max_commands: int = Field(128, strict=True, ge=1, le=128)
    io_timeout_seconds: float = Field(5.0, strict=True, ge=0.1, le=5.0)


class ProtocolsCfg(_Strict):
    """Optional protocol adapters. A null port excludes that adapter."""

    enabled: bool = Field(False, strict=True)
    host: Literal["127.0.0.1", "::1"] = "127.0.0.1"
    limits: ProtocolLimits = Field(default_factory=ProtocolLimits)
    redis_port: int | None = Field(6379, strict=True, ge=1, le=65535)
    memcached_port: int | None = Field(11211, strict=True, ge=1, le=65535)
    mq_port: int | None = Field(15672, strict=True, ge=1, le=65535)
    ssh_port: int | None = Field(None, strict=True, ge=1, le=65535)
    postgres_port: int | None = Field(None, strict=True, ge=1, le=65535)
    cloud_port: int | None = Field(None, strict=True, ge=1, le=65535)
    mcp_port: int | None = Field(None, strict=True, ge=1, le=65535)

    def ports(self) -> dict[ProtocolName, int | None]:
        result: dict[ProtocolName, int | None] = {
            ProtocolName.REDIS: self.redis_port,
            ProtocolName.MEMCACHED: self.memcached_port,
            ProtocolName.MQ: self.mq_port,
        }
        for name, port in (
            (ProtocolName.SSH, self.ssh_port),
            (ProtocolName.POSTGRES, self.postgres_port),
            (ProtocolName.CLOUD, self.cloud_port),
            (ProtocolName.MCP, self.mcp_port),
        ):
            if port is not None:
                result[name] = port
        return result

    @model_validator(mode="after")
    def _distinct_ports(self) -> ProtocolsCfg:
        ports = [port for port in self.ports().values() if port is not None]
        if len(set(ports)) != len(ports):
            raise ValueError("protocols must use distinct ports")
        return self


class PolymorphismCfg(_Strict):
    enabled: bool = Field(False, strict=True)
    seed: int | None = Field(None, ge=0, le=2_147_483_647)
    industry: PolymorphicIndustry = "auto"
    canary_style: CanaryStyle = "legacy"
    reject_canonical_paths: bool = Field(True, strict=True)
    field_aliasing: bool = Field(True, strict=True)
    error_style: ErrorStyle = "auto"
    anti_fingerprint: bool = Field(True, strict=True)


class Scenario(_Strict):
    persona: PersonaCfg
    world: WorldCfg
    gateway: GatewayCfg = Field(default_factory=GatewayCfg)
    protocols: ProtocolsCfg = Field(default_factory=ProtocolsCfg)
    async_jobs: AsyncJobsCfg = Field(default_factory=AsyncJobsCfg)
    polymorphism: PolymorphismCfg = Field(default_factory=PolymorphismCfg)
    clue_tracking_ttl_seconds: int = Field(86400, strict=True, ge=60, le=2592000)
    chains: ChainsCfg = Field(default_factory=ChainsCfg)
    friction: FrictionCfg = Field(default_factory=FrictionCfg)

    @model_validator(mode="after")
    def _cross_refs(self) -> Scenario:
        problems = validate_cross_references(self)
        if problems:
            raise ValueError("; ".join(problems))
        return self


def validate_cross_references(sc: Scenario) -> list[str]:
    problems: list[str] = []
    for name, table in sc.world.tables.items():
        if isinstance(table.rows, str) and table.rows != "@users":
            problems.append(f"table '{name}': rows must be an int or '@users'")
        if isinstance(table.rows, int) and table.rows <= 0:
            problems.append(f"table '{name}': rows must be positive")
        if len(set(table.columns)) != len(table.columns):
            problems.append(f"table '{name}': duplicate columns")
    if "accounts" not in sc.world.tables:
        problems.append("world.tables must define 'accounts'")
    root = sc.world.vfs.root.rstrip("/")
    seen: set[str] = set()
    for f in sc.world.vfs.files:
        if not f.path.startswith("/"):
            problems.append(f"vfs file '{f.path}' must be absolute")
        if f.path in seen:
            problems.append(f"vfs file '{f.path}' declared twice")
        seen.add(f.path)
        if f.kind == "template" and not f.template:
            problems.append(f"vfs file '{f.path}': kind=template requires 'template'")
        if f.kind == "static" and f.content is None:
            problems.append(f"vfs file '{f.path}': kind=static requires 'content'")
    if not root.startswith("/"):
        problems.append("vfs.root must be absolute")
    for svc in sc.world.services:
        if not svc.responder:
            problems.append(f"service '{svc.host}' lacks responder")
    for chain_id, valid_stages in VALID_CHAIN_STAGES.items():
        toggle: ChainToggle = getattr(sc.chains, chain_id)
        for stage_id, req_attempts in toggle.min_attempts.items():
            if stage_id not in valid_stages:
                allowed = ", ".join(sorted(valid_stages))
                problems.append(
                    f"chains.{chain_id}.min_attempts: unknown stage '{stage_id}' "
                    f"(expected one of: {allowed})"
                )
            if req_attempts < 1 or req_attempts > 50:
                problems.append(
                    f"chains.{chain_id}.min_attempts['{stage_id}']: must be between 1 and 50"
                )
    return problems


def load_scenario(path: str | Path) -> Scenario:
    p = Path(path)
    with p.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    if not isinstance(raw, dict):
        raise TypeError(f"Scenario file {p} must contain a YAML mapping")
    return Scenario.model_validate(raw)
