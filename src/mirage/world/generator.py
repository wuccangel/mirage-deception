"""BaseWorld: deterministic, scenario-driven entity generation (users, tables, hosts)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from mirage.config.scenario import Scenario
from mirage.core.compat import UTC
from mirage.core.rng import DeterministicRNG

_FIRST = ["alice", "bob", "carol", "david", "emma", "frank", "grace", "henry", "irene", "jack", "karen", "liam", "mia", "noah", "olivia", "paul", "quinn", "ryan", "sara", "tom", "uma", "victor", "wendy", "xavier", "yara", "zane", "chloe", "diego", "elena", "felix", "gina", "hugo", "isla", "jonas", "kira", "leo", "maya", "nina", "oscar", "petra", "rafael"]
_LAST = ["chen", "wang", "li", "zhang", "liu", "smith", "jones", "brown", "garcia", "miller", "davis", "wilson", "moore", "taylor", "anderson", "thomas", "jackson", "white", "harris", "martin", "thompson", "lee", "walker", "hall", "allen", "young", "king", "wright", "scott", "green", "baker", "adams", "nelson", "hill", "ramos", "campbell", "mitchell", "roberts", "carter"]
_TITLE_NOUNS = ("Cloud Spend", "Reserved Instances", "Cost Allocation", "Budget Variance",
                "Chargeback", "Savings Plan", "Tagging Compliance", "Egress Costs",
                "Storage Tiering", "Forecast")
_PERIODS = ("2026-Q1", "2026-Q2", "2026-Q3", "2026-M07", "2026-M08", "2026-M09", "2026-M10")
_STATUSES = ("open", "in_progress", "resolved", "closed", "pending_review")
_ACTIONS = ("login", "logout", "report.view", "report.export", "ticket.update",
            "ticket.create", "config.view", "user.update")
_TICKET_SUBJECTS = (
    "Cost anomaly in {host}", "Request access to {host}", "Export job slow on {host}",
    "Webhook delivery failing for {host}", "Review budget alert for {user}",
    "Quarterly reconciliation for {user}", "Cleanup stale resources near {host}",
)
_TICKET_BODIES = (
    "Opened by {user}. Observed behaviour on {host}; please investigate and update.",
    "{user} reports repeated timeouts when calling {host}. Attaching context in follow-up.",
    "Routine review requested by {user}. Related service: {host}.",
)
_EPOCH = datetime(2026, 9, 1, 8, 0, 0, tzinfo=UTC)


@dataclass(frozen=True, slots=True)
class User:
    id: int
    username: str
    email: str
    role: str
    pwd_hash: str
    created_at: str


class BaseWorld:
    """Immutable, deterministic world derived only from (scenario, seed)."""

    def __init__(self, scenario: Scenario, seed: int) -> None:
        self.scenario = scenario
        self.seed = seed
        self.rng = DeterministicRNG(seed)
        self.domain = scenario.persona.company_domain
        self.internal_hosts: list[str] = sorted(
            {s.host for s in scenario.world.services}
            | {f"nexa-fin-app-01.{self.domain}", f"nexa-fin-db-01.{self.domain}"}
        )
        self.users: list[User] = self._build_users()
        self._users_by_name = {u.username: u for u in self.users}

    # ---- users ------------------------------------------------------------
    def _build_users(self) -> list[User]:
        cfg = self.scenario.world.users
        names = [f"{f}.{l}" for f in _FIRST for l in _LAST]
        self.rng.derive("users", "names").shuffle(names)
        roles: list[str] = []
        for role, n in cfg.roles.items():
            roles.extend([role] * n)
        self.rng.derive("users", "roles").shuffle(roles)
        users: list[User] = []
        for i in range(cfg.count):
            uname = names[i] if i < len(names) else f"{names[i % len(names)]}{i}"
            ts = (_EPOCH - timedelta(days=30 + self.rng.derive("users", "age", i).randint(0, 700)))
            users.append(
                User(
                    id=i + 1,
                    username=uname,
                    email=f"{uname}@{self.domain}",
                    role=roles[i],
                    pwd_hash=self._bcrypt_like(i),
                    created_at=ts.isoformat(timespec="seconds"),
                )
            )
        return users

    def _bcrypt_like(self, idx: int) -> str:
        alphabet = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
        r = self.rng.derive("users", "hash", idx)
        body = "".join(r.choice(alphabet) for _ in range(53))
        return f"$2b$12${body}"

    def user_by_id(self, uid: int) -> User | None:
        return self.users[uid - 1] if 1 <= uid <= len(self.users) else None

    def user_by_name(self, username: str) -> User | None:
        return self._users_by_name.get(username)

    def first_user_with_role(self, role: str) -> User | None:
        return next((u for u in self.users if u.role == role), None)

    # ---- tables -----------------------------------------------------------
    def table_names(self) -> list[str]:
        return list(self.scenario.world.tables)

    def table_columns(self, table: str) -> list[str]:
        return list(self.scenario.world.tables[table].columns)

    def table_rowcount(self, table: str) -> int:
        rows = self.scenario.world.tables[table].rows
        return len(self.users) if rows == "@users" else int(rows)

    def row(self, table: str, idx: int) -> dict[str, Any]:
        """Return row ``idx`` (0-based) as a dict ordered by scenario column order."""
        rid = idx + 1
        r = self.rng.derive("row", table, rid)
        nusers = len(self.users)
        host = r.choice(self.internal_hosts)
        user = self.users[r.randrange(nusers)]
        full: dict[str, Any]
        if table == "accounts":
            u = self.users[idx]
            full = {"id": u.id, "username": u.username, "email": u.email, "role": u.role,
                    "pwd_hash": u.pwd_hash, "created_at": u.created_at}
        elif table == "reports":
            full = {
                "id": rid,
                "title": f"{r.choice(_TITLE_NOUNS)} Report {rid:04d}",
                "owner_id": user.id,
                "period": r.choice(_PERIODS),
                "amount": f"{r.uniform(800, 250000):.2f}",
            }
        elif table == "ops_tickets":
            ops = [u for u in self.users if u.role != "viewer"] or self.users
            assignee = ops[r.randrange(len(ops))]
            subj = r.choice(_TICKET_SUBJECTS).format(host=host, user=user.username)
            body = r.choice(_TICKET_BODIES).format(host=host, user=user.username)
            full = {"id": rid, "title": subj, "assignee_id": assignee.id,
                    "status": r.choice(_STATUSES), "body": body}
        elif table == "audit_events":
            ts = _EPOCH + timedelta(minutes=rid * 7 + r.randint(0, 6))
            full = {"id": rid, "actor_id": user.id, "action": r.choice(_ACTIONS),
                    "ts": ts.isoformat(timespec="seconds")}
        else:
            full = {}
        cols = self.table_columns(table)
        return {c: full.get(c, f"{c}-{rid}") for c in cols}
