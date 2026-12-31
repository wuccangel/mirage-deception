"""WorldView = BaseWorld ⊕ Delta ⊕ FactLedger, plus the WorldManager that builds views."""

from __future__ import annotations

import hashlib
from collections import OrderedDict
from datetime import timedelta
from typing import Any

from jinja2 import StrictUndefined
from jinja2.sandbox import SandboxedEnvironment

from mirage.config.scenario import Scenario
from mirage.core.clock import Clock
from mirage.core.events import EventBus, TelemetryEvent
from mirage.core.rng import DeterministicRNG
from mirage.core.types import EventType, SeedScope
from mirage.polymorphism.mapper import PolymorphicProfile, build_profile
from mirage.polymorphism.stealth import generate_stealth_canary
from mirage.storage.repos import CanaryRepo, DeltaRepo, FactRepo, SessionRecord
from mirage.world.canaries import CANARY_SPECS, generate_canary
from mirage.world.facts import FactLedger
from mirage.world.generator import _EPOCH, BaseWorld
from mirage.world.iam import VirtualIAM
from mirage.world.schema_store import SchemaStore
from mirage.world.services import ServiceRegistry
from mirage.world.templates import TEMPLATES
from mirage.world.vfs import NodeType, VfsNode, VirtualFS, normalize_path

_LOG_LEVELS = ("INFO", "INFO", "INFO", "INFO", "WARN", "DEBUG")
_LOG_MODULES = ("auth", "reports", "tickets", "export", "scheduler")
# Low-privilege synthetic canaries accepted as scoped read-only service tokens on
# /api/v1/me and /api/v1/tickets preview views within the issuing session only.
READONLY_SERVICE_CANARIES: frozenset[str] = frozenset(
    {
        "graphql_token",
        "oauth_access_token",
        "env_secret",
        "reset_flow_canary",
        "pref_state_canary",
        "cors_api_key_canary",
        "repo_snapshot_canary",
        "assistant_context_canary",
        "csrf_rotated_token",
    }
)


def session_rng_seed(session_id: str) -> int:
    return int.from_bytes(hashlib.sha256(session_id.encode()).digest()[:8], "big")


class WorldView:
    """Everything one session can observe. Reads are consistent by construction."""

    def __init__(
        self,
        session: SessionRecord,
        base: BaseWorld,
        ledger: FactLedger,
        manager: WorldManager,
    ) -> None:
        self.session = session
        self.base = base
        self.ledger = ledger
        self._mgr = manager
        self.session_rng = DeterministicRNG(session_rng_seed(session.session_id))
        self.schema = SchemaStore(base)
        self.vfs = VirtualFS(base.scenario.world.vfs, self._render_file)
        self.services = ServiceRegistry(base.scenario.world.services)
        self.iam = VirtualIAM(
            signing_secret=self.session_rng.hex_token(32, "jwt_secret"),
            kid=self.canary_value("jwt_kid"),
            session_id=session.session_id,
        )
        self._file_overrides: dict[str, str] = {}
        self._issued: set[str] = set()
        self._dynamic_service_canaries: dict[str, str] = {}
        self._apply_canary_overlay()

    # ---- canaries ---------------------------------------------------------
    def canary_value(self, name: str) -> str:
        profile = self._mgr.polymorphic_profile
        if profile.canary_style == "stealth":
            return generate_stealth_canary(
                self.session_rng,
                name,
                deployment_seed=profile.seed,
                session_id=self.session.session_id,
            )
        return generate_canary(self.session_rng, name)

    def match_readonly_service_canary(self, token: str) -> str | None:
        """Return canary name if ``token`` is a session-issued read-only service canary."""
        if not token:
            return None
        dyn = self._dynamic_service_canaries.get(token) or self.ledger.peek(
            "service_canary_alias", token
        )
        if dyn and dyn in READONLY_SERVICE_CANARIES:
            return dyn
        for name in READONLY_SERVICE_CANARIES:
            if token == self.canary_value(name) and (
                name in self._issued or token in self._mgr.known_canaries
            ):
                return name
        return None

    def _apply_canary_overlay(self) -> None:
        """Session-unique canary account in the accounts table (shape-preserving)."""
        user = self.base.first_user_with_role("viewer")
        if user is None:
            return
        pw = self.canary_value("viewer_password")
        self.schema.set_override(
            "accounts", user.id, {"pwd_hash": "sha256$" + hashlib.sha256(pw.encode()).hexdigest()}
        )

    @property
    def canary_username(self) -> str:
        user = self.base.first_user_with_role("viewer")
        assert user is not None
        return user.username

    async def issue_canary(self, name: str, where: str) -> str:
        """Mark a canary as revealed to the visitor (register + emit event once)."""
        value = self.canary_value(name)
        if name in self._issued:
            return value
        self._issued.add(name)
        kind = CANARY_SPECS[name]
        ts = self._mgr.clock.iso_now()
        await self._mgr.canary_repo.register(value, kind.value, self.session.session_id, where, ts)
        self._mgr.detector_register(value)
        self._mgr.emit(
            EventType.CANARY_ISSUED, self.session.session_id,
            {"name": name, "kind": kind.value, "where": where},
        )
        return value

    async def register_canary_token(self, token: str, kind: str, where: str) -> None:
        """Register a dynamically minted credential (e.g. a signed JWT) as a canary."""
        await self._mgr.canary_repo.register(
            token, kind, self.session.session_id, where, self._mgr.clock.iso_now()
        )
        self._mgr.detector_register(token)
        self._mgr.emit(
            EventType.CANARY_ISSUED, self.session.session_id,
            {"name": "issued_token", "kind": kind, "where": where},
        )

    async def issue_dynamic_service_canary(
        self,
        base_name: str,
        prefix: str,
        salt: str,
        where: str,
        *,
        hex_bytes: int = 14,
    ) -> str:
        """Issue primary canary first, then unique per-context tokens of the same family."""
        if base_name not in self._issued:
            return await self.issue_canary(base_name, where)
        profile = self._mgr.polymorphic_profile
        if profile.canary_style == "stealth":
            token = generate_stealth_canary(
                self.session_rng,
                base_name,
                deployment_seed=profile.seed,
                session_id=self.session.session_id,
                salt=salt,
            )
        else:
            rng = self.session_rng.derive("dyn_canary", base_name, salt)
            token = f"{prefix}{rng.randbytes(hex_bytes).hex()}"
        kind = CANARY_SPECS[base_name].value
        await self.register_canary_token(token, kind, where)
        self._dynamic_service_canaries[token] = base_name
        await self.ledger.establish("service_canary_alias", token, base_name, where)
        return token

    # ---- files ------------------------------------------------------------
    def _render_file(self, spec_index: int, page: int) -> str:
        cfg = self.base.scenario.world.vfs.files[spec_index]
        if cfg.path in self._file_overrides:
            return self._file_overrides[cfg.path]
        if cfg.kind == "static":
            return cfg.content or ""
        if cfg.kind == "template":
            ops_users = [u for u in self.base.users if u.role != "viewer"][:12]
            log_file = next(
                (f.path for f in self.base.scenario.world.vfs.files if f.kind == "log_stream"),
                "/var/log/nexacloud/app.log",
            )
            ctx = {
                "domain": self.base.domain,
                "ops_users": ops_users,
                "log_path": log_file,
                **{n: self.canary_value(n) for n in CANARY_SPECS},
            }
            return self._mgr.jinja.from_string(TEMPLATES[cfg.template or ""]).render(**ctx)
        return self._render_log(int(cfg.params.get("lines_per_page", 200)), page)

    def _render_log(self, lines_per_page: int, page: int) -> str:
        out: list[str] = []
        users = self.base.users
        for i in range(lines_per_page):
            n = page * lines_per_page + i
            r = self.base.rng.derive("log", n)
            ts = _EPOCH + timedelta(seconds=n * 37 + r.randint(0, 30))
            u = users[r.randrange(len(users))]
            host = r.choice(self.base.internal_hosts)
            out.append(
                f"{ts.strftime('%Y-%m-%dT%H:%M:%SZ')} {r.choice(_LOG_LEVELS):<5} "
                f"[{r.choice(_LOG_MODULES)}] user={u.username} peer={host} "
                f"req_id={r.randbytes(4).hex()}"
            )
        return "\n".join(out) + "\n"

    async def read_file(self, path: str, page: int = 0) -> str:
        """Read a virtual file; registers any canaries embedded in it as issued."""
        node = self.vfs.stat(path)
        text = self.vfs.read(path, page)
        if node.spec_index >= 0:
            for name in self.base.scenario.world.vfs.files[node.spec_index].canaries:
                await self.issue_canary(name, where=f"vfs:{node.path}")
        return text

    # ---- deltas -----------------------------------------------------------
    def apply_delta(self, kind: str, key: str, value: Any) -> None:
        if kind == "row":
            table, rid = key.split(":", 1)
            self.schema.set_override(table, int(rid), value)
        elif kind == "file":
            norm = normalize_path(key)
            content = str(value)
            self._file_overrides[norm] = content
            if not self.vfs.exists(norm):
                self.vfs.add_file(
                    norm,
                    VfsNode(
                        norm,
                        NodeType.FILE,
                        size=len(content.encode("utf-8")),
                        kind="static",
                        spec_index=-1,
                        content=content,
                    ),
                )
            else:
                self.vfs.stat(norm).content = content

    async def record_delta(self, kind: str, key: str, value: Any) -> None:
        self.apply_delta(kind, key, value)
        await self._mgr.delta_repo.append(
            self.session.session_id, kind, key, value, self._mgr.clock.iso_now()
        )

    def describe(self) -> dict[str, Any]:
        """Admin-facing summary of the session's world state."""
        return {
            "seed": self.base.seed,
            "users": len(self.base.users),
            "tables": {t: self.schema.count(t) for t in self.schema.tables()},
            "vfs_paths": len(self.vfs.all_paths()),
            "services": self.services.hosts(),
            "issued_canaries": sorted(self._issued),
            "facts": self.ledger.snapshot(),
        }


class WorldManager:
    def __init__(
        self,
        scenario: Scenario,
        clock: Clock,
        bus: EventBus,
        fact_repo: FactRepo,
        delta_repo: DeltaRepo,
        canary_repo: CanaryRepo,
        max_views: int = 256,
        polymorphic_profile: PolymorphicProfile | None = None,
    ) -> None:
        self.scenario = scenario
        self.clock = clock
        self.bus = bus
        self.fact_repo = fact_repo
        self.delta_repo = delta_repo
        self.canary_repo = canary_repo
        self.polymorphic_profile = polymorphic_profile or build_profile(
            scenario.polymorphism, scenario
        )
        self.jinja = SandboxedEnvironment(autoescape=False, undefined=StrictUndefined)
        self._bases: dict[int, BaseWorld] = {}
        self._views: OrderedDict[str, WorldView] = OrderedDict()
        self._max_views = max_views
        self._known_canaries: set[str] = set()

    # ---- seed -------------------------------------------------------------
    def seed_for_session(self, session_id: str) -> int:
        if self.scenario.world.seed_scope is SeedScope.SESSION:
            return session_rng_seed(session_id)
        return self.scenario.world.base_seed

    def base_for(self, seed: int) -> BaseWorld:
        if seed not in self._bases:
            self._bases[seed] = BaseWorld(self.scenario, seed)
        return self._bases[seed]

    # ---- views ------------------------------------------------------------
    async def view_for(self, session: SessionRecord) -> WorldView:
        sid = session.session_id
        if sid in self._views:
            self._views.move_to_end(sid)
            return self._views[sid]
        ledger = FactLedger(self.fact_repo, sid)
        await ledger.load()
        view = WorldView(session, self.base_for(session.world_seed), ledger, self)
        for kind, key, value in await self.delta_repo.load(sid):
            view.apply_delta(kind, key, value)
        self._views[sid] = view
        while len(self._views) > self._max_views:
            self._views.popitem(last=False)
        return view

    # ---- canary detector support -----------------------------------------
    async def load_canaries(self) -> None:
        self._known_canaries = set(await self.canary_repo.all_tokens())

    def detector_register(self, token: str) -> None:
        self._known_canaries.add(token)

    @property
    def known_canaries(self) -> set[str]:
        return self._known_canaries

    def emit(self, etype: EventType, session_id: str | None, payload: dict[str, Any]) -> None:
        self.bus.publish(
            TelemetryEvent(ts=self.clock.iso_now(), session_id=session_id, type=etype,
                           payload=payload)
        )
