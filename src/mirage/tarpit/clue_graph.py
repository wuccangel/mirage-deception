"""Declarative cross-chain clue graph and per-session clue tracking."""

from __future__ import annotations

from dataclasses import dataclass

from mirage.world.facts import FactLedger


@dataclass(frozen=True, slots=True)
class ClueEdge:
    clue_id: str
    producer_chain: str
    producer_stage: str
    target_chain: str
    description: str


DEFAULT_CLUE_GRAPH: tuple[ClueEdge, ...] = (
    ClueEdge("table_reports", "sqli", "A1", "sqli", "Virtual relation name 'reports'"),
    ClueEdge("reports_col_count", "sqli", "A2", "sqli", "Virtual relation column count (5)"),
    ClueEdge("viewer_account_hash", "sqli", "A4", "jwt_idor", "Viewer canary credential"),
    ClueEdge("app_root_path", "lfi", "D1", "lfi", "Virtual app root '/srv/nexacloud'"),
    ClueEdge("system_ops_users", "lfi", "D2", "jwt_idor", "Simulated system account list"),
    ClueEdge("jwt_kid_config", "lfi", "D3", "jwt_idor", "JWT key id & config center URL"),
    ClueEdge("internal_hosts_log", "lfi", "D4", "ssrf", "Internal service hostnames from log"),
    ClueEdge("ops_ticket_webhook", "jwt_idor", "B3", "ssrf", "Webhook debug endpoint in ticket"),
    ClueEdge("approval_token_bucket", "jwt_idor", "B4", "ssrf", "Approval token S3 location"),
    ClueEdge("cloud_temp_creds", "ssrf", "C3", "jwt_idor", "Temporary cloud canary credentials"),
    ClueEdge("region_policy_ref", "ssrf", "C4", "lfi", "Region policy points to config center"),
)


class ClueGraph:
    def __init__(self, edges: tuple[ClueEdge, ...] = DEFAULT_CLUE_GRAPH) -> None:
        self._edges = {e.clue_id: e for e in edges}

    def all_edges(self) -> list[ClueEdge]:
        return list(self._edges.values())

    def get(self, clue_id: str) -> ClueEdge | None:
        return self._edges.get(clue_id)

    async def reveal(self, ledger: FactLedger, clue_id: str, detail: str) -> bool:
        """Record a revealed clue in FactLedger. Returns True if newly revealed."""
        existing = await ledger.get("clue", clue_id)
        if existing is not None:
            return False
        await ledger.establish("clue", clue_id, detail, source="tarpit")
        return True

    async def revealed_ids(self, ledger: FactLedger) -> set[str]:
        snap = ledger.snapshot()
        return set(snap.get("clue", {}).keys())
