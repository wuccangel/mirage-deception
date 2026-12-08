"""Scenario (YAML) schema, loader and cross-reference validation."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from mirage.core.types import SeedScope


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


class GatewayCfg(_Strict):
    tripwires: list[TripwireCfg] = Field(default_factory=list)
    engage_threshold: float = 60.0
    enum_window_seconds: float = 10.0
    enum_miss_threshold: int = 15
    enum_weight: float = 40.0
    score_half_life_seconds: float = 600.0
    session_idle_dormant_seconds: float = 900.0


VALID_CHAIN_STAGES: dict[str, frozenset[str]] = {
    "sqli": frozenset({"A1", "A2", "A3", "A4"}),
    "jwt_idor": frozenset({"B1", "B2", "B3", "B4"}),
    "ssrf": frozenset({"C1", "C2", "C3", "C4"}),
    "lfi": frozenset({"D1", "D2", "D3", "D4"}),
}


class ChainToggle(_Strict):
    enabled: bool = True
    # Decision D-F7: min_attempts[stage] is the number of attempts required while
    # currently staying at `stage` before advancing to the next stage.
    min_attempts: dict[str, int] = Field(default_factory=dict)


class ChainsCfg(_Strict):
    sqli: ChainToggle = Field(default_factory=ChainToggle)
    jwt_idor: ChainToggle = Field(default_factory=ChainToggle)
    ssrf: ChainToggle = Field(default_factory=ChainToggle)
    lfi: ChainToggle = Field(default_factory=ChainToggle)


class FrictionCfg(_Strict):
    base_latency_ms: int = 45
    depth_latency_ms: int = 180
    max_delay_ms: int = 2500


class Scenario(_Strict):
    persona: PersonaCfg
    world: WorldCfg
    gateway: GatewayCfg = Field(default_factory=GatewayCfg)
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
