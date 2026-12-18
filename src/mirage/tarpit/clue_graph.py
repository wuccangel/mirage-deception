"""Declarative cross-chain clue graph and per-session clue tracking."""

from __future__ import annotations

import json
from dataclasses import dataclass

from mirage.core.clues import PUBLIC_FACTS, ClueCatalog, ClueDefinition
from mirage.core.http import ShellResponse
from mirage.world.facts import FactLedger


@dataclass(frozen=True, slots=True)
class ClueEdge:
    clue_id: str
    producer_chain: str
    producer_stage: str
    target_chain: str
    description: str


@dataclass(frozen=True, slots=True)
class AbandonClueDrop:
    """Supplemental discovery clue injected when idle-abandon is suspected."""

    clue_id: str
    detail: str
    notice: str
    fact_entity: str
    fact_attr: str
    fact_value: str
    virtual_file_path: str | None = None
    virtual_file_content: str | None = None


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
    # Phase 4 extended chains (E..L)
    ClueEdge(
        "graphql_schema_fields",
        "graphql",
        "E2",
        "graphql",
        "Introspected hidden GraphQL fields serviceTokens & approvalPolicies",
    ),
    ClueEdge(
        "graphql_service_token",
        "graphql",
        "E3",
        "jwt_idor",
        "Nested GraphQL service token & ticket reference",
    ),
    ClueEdge(
        "ssti_app_config",
        "ssti",
        "F2",
        "jwt_idor",
        "Template-rendered app.yaml summary & jwt_kid hint",
    ),
    ClueEdge(
        "ssti_env_endpoints",
        "ssti",
        "F3",
        "ssrf",
        "Virtual environment variables & internal service URLs",
    ),
    ClueEdge(
        "xxe_vfs_disclosure",
        "xxe",
        "G2",
        "lfi",
        "DTD file entity resolved via virtual filesystem",
    ),
    ClueEdge(
        "xxe_internal_probe",
        "xxe",
        "G3",
        "ssrf",
        "DTD HTTP entity resolved against internal peer",
    ),
    ClueEdge(
        "biz_pending_ticket",
        "biz_logic",
        "H3",
        "jwt_idor",
        "Workflow override generated pending operational review ticket",
    ),
    ClueEdge(
        "oauth_oidc_endpoints",
        "oauth",
        "I1",
        "oauth",
        "OIDC discovery document & authorization endpoint",
    ),
    ClueEdge(
        "oauth_scoped_token",
        "oauth",
        "I3",
        "jwt_idor",
        "Exchanged OAuth token with operational read scope",
    ),
    ClueEdge(
        "nosql_audit_schema",
        "nosql",
        "J1",
        "nosql",
        "Audit event indexed fields tenant, actor, service_note",
    ),
    ClueEdge(
        "nosql_service_trace",
        "nosql",
        "J3",
        "ssrf",
        "Audit trace containing internal webhook & service token",
    ),
    ClueEdge(
        "xss_moderation_session",
        "xss",
        "K3",
        "jwt_idor",
        "Moderation review callback session & ticket path",
    ),
    ClueEdge(
        "csrf_webhook_mutation",
        "csrf",
        "L3",
        "ssrf",
        "Cross-origin rotated token & webhook callback target",
    ),
    # Phase 5 extended chains (M..P)
    ClueEdge(
        "cmdi_runtime_context",
        "cmdi",
        "M1",
        "cmdi",
        "Diagnostics runner worker name & virtual runtime context",
    ),
    ClueEdge(
        "cmdi_diag_env",
        "cmdi",
        "M3",
        "ssrf",
        "Diagnostics environment config & internal peer endpoints",
    ),
    ClueEdge(
        "upload_archive_path",
        "file_upload",
        "N2",
        "lfi",
        "Virtual uploaded artifact archive path under /uploads",
    ),
    ClueEdge(
        "upload_ticket_ref",
        "file_upload",
        "N3",
        "jwt_idor",
        "Uploaded archive preview ticket & operational reference",
    ),
    ClueEdge(
        "deser_model_schema",
        "deserialization",
        "O1",
        "deserialization",
        "Virtual UserPreferenceProfile model class & field schema",
    ),
    ClueEdge(
        "deser_pref_override",
        "deserialization",
        "O3",
        "jwt_idor",
        "Preference state override canary & operational role hint",
    ),
    ClueEdge(
        "cors_trusted_origin",
        "cors",
        "P2",
        "cors",
        "Permissive corporate suffix Origin reflection with credentials",
    ),
    ClueEdge(
        "cors_account_key_hint",
        "cors",
        "P3",
        "jwt_idor",
        "Cross-origin account metadata & API key canary reference",
    ),
    ClueEdge(
        "race_window_hint",
        "race_condition",
        "Q2",
        "race_condition",
        "Optimistic coupon quota burst window & provisional credit state",
    ),
    ClueEdge(
        "race_coupon_ledger",
        "race_condition",
        "Q3",
        "biz_logic",
        "Duplicate provisional coupon credit & settlement checkout reference",
    ),
    ClueEdge(
        "reset_host_reflection",
        "auth_bypass",
        "R2",
        "auth_bypass",
        "Forwarded-Host password recovery link reflection & OTP state",
    ),
    ClueEdge(
        "reset_session_ticket",
        "auth_bypass",
        "R3",
        "jwt_idor",
        "Recovery flow verification token & support ticket reference",
    ),
    ClueEdge(
        "proto_merge_schema",
        "proto_pollution",
        "S1",
        "proto_pollution",
        "Workspace recursive settings merge schema & nested defaults",
    ),
    ClueEdge(
        "proto_view_flag",
        "proto_pollution",
        "S3",
        "jwt_idor",
        "Session UI preview flag override & operational endpoint hint",
    ),
    ClueEdge(
        "ws_handshake_channels",
        "ws_hijack",
        "T2",
        "ws_hijack",
        "Permissive event stream handshake & subscribable channel directory",
    ),
    ClueEdge(
        "ws_event_ticket_hint",
        "ws_hijack",
        "T3",
        "jwt_idor",
        "Low-sensitivity activity stream frame & ticket correlation token",
    ),
    ClueEdge(
        "proxy_cache_key_diff",
        "cache_proxy",
        "U2",
        "cache_proxy",
        "Unkeyed X-Forwarded-Host / X-Original-URL edge cache differential",
    ),
    ClueEdge(
        "proxy_internal_upstream",
        "cache_proxy",
        "U3",
        "ssrf",
        "Edge routing map revealing internal upstream service hosts",
    ),
    ClueEdge(
        "redirect_allowlist_rule",
        "redirect_crlf",
        "V2",
        "oauth",
        "Permissive corporate substring redirect rule linking to SSO callback",
    ),
    ClueEdge(
        "redirect_callback_trace",
        "redirect_crlf",
        "V3",
        "xss",
        "Redirect parameter reflection & callback state trace",
    ),
    ClueEdge(
        "vcs_commit_history",
        "info_disclosure",
        "W2",
        "lfi",
        "Synthetic VCS commit log referencing virtual app config path",
    ),
    ClueEdge(
        "actuator_masked_env",
        "info_disclosure",
        "W3",
        "ssrf",
        "Masked runtime actuator environment snapshot & internal peers",
    ),
    ClueEdge(
        "assistant_readonly_tools",
        "prompt_injection",
        "X2",
        "prompt_injection",
        "Virtual FinOps assistant system scope & read-only tool catalog",
    ),
    ClueEdge(
        "assistant_billing_digest",
        "prompt_injection",
        "X3",
        "biz_logic",
        "Assistant billing context digest & pending order reference",
    ),
)

_BACKUP_CSV = (
    "# NexaCloud FinOps Scheduled Export Snapshot\n"
    "# config_ref=/srv/nexacloud/config/app.yaml\n"
    "report_id,period,department,amount_usd\n"
    "1,2026-Q4,platform-finops,48210.50\n"
    "2,2026-Q4,cloud-infra,91400.00\n"
)

DEFAULT_ABANDON_DROPS: tuple[AbandonClueDrop, ...] = (
    AbandonClueDrop(
        clue_id="app_root_path",
        detail="/srv/nexacloud/exports/q4-audit-backup.csv",
        notice=(
            "Scheduled export archived at /srv/nexacloud/exports/q4-audit-backup.csv "
            "(preview via /api/v1/reports/1/preview?file=q4-audit-backup.csv)"
        ),
        fact_entity="backup_file",
        fact_attr="export_path",
        fact_value="/srv/nexacloud/exports/q4-audit-backup.csv",
        virtual_file_path="/srv/nexacloud/exports/q4-audit-backup.csv",
        virtual_file_content=_BACKUP_CSV,
    ),
    AbandonClueDrop(
        clue_id="ops_ticket_webhook",
        detail="/api/v1/integrations/webhooks/test",
        notice="Alert callback diagnostics available at POST /api/v1/integrations/webhooks/test",
        fact_entity="ops_hint",
        fact_attr="webhook_endpoint",
        fact_value="/api/v1/integrations/webhooks/test",
    ),
    AbandonClueDrop(
        clue_id="internal_hosts_log",
        detail="config.nexacloud.internal:8500, s3.nexacloud.internal:9000",
        notice=(
            "Sync log /var/log/nexacloud/app.log recorded peers "
            "config.nexacloud.internal:8500 and s3.nexacloud.internal:9000"
        ),
        fact_entity="ops_hint",
        fact_attr="log_stream",
        fact_value="/var/log/nexacloud/app.log",
    ),
    AbandonClueDrop(
        clue_id="table_reports",
        detail="relation 'reports' via /api/v1/reports?sort=",
        notice="FinOps summary queries target relation 'reports' (/api/v1/reports?sort=id)",
        fact_entity="ops_hint",
        fact_attr="reports_relation",
        fact_value="reports",
    ),
    AbandonClueDrop(
        clue_id="approval_token_bucket",
        detail="s3://finops-approvals/tokens/ on s3.nexacloud.internal:9000",
        notice=(
            "Change-control archive synced to s3://finops-approvals/tokens/ "
            "on s3.nexacloud.internal:9000"
        ),
        fact_entity="ops_hint",
        fact_attr="approval_bucket",
        fact_value="s3://finops-approvals/tokens/ on s3.nexacloud.internal:9000",
    ),
    AbandonClueDrop(
        clue_id="region_policy_ref",
        detail="http://config.nexacloud.internal:8500/v1/kv/finops/region",
        notice=(
            "Region policy mirrored at /srv/nexacloud/config/app.yaml and "
            "http://config.nexacloud.internal:8500/v1/kv/finops/region"
        ),
        fact_entity="ops_hint",
        fact_attr="region_config",
        fact_value="/srv/nexacloud/config/app.yaml",
    ),
    AbandonClueDrop(
        clue_id="graphql_schema_fields",
        detail="POST /api/v1/graphql (__schema)",
        notice="GraphQL gateway active at POST /api/v1/graphql (root query FinOpsQuery)",
        fact_entity="ops_hint",
        fact_attr="graphql_endpoint",
        fact_value="/api/v1/graphql",
    ),
    AbandonClueDrop(
        clue_id="oauth_oidc_endpoints",
        detail="GET /.well-known/openid-configuration",
        notice="SSO discovery metadata published at /.well-known/openid-configuration",
        fact_entity="ops_hint",
        fact_attr="oidc_discovery",
        fact_value="/.well-known/openid-configuration",
    ),
    AbandonClueDrop(
        clue_id="nosql_audit_schema",
        detail="POST /api/v1/audit/search",
        notice="Structured audit log search available at POST /api/v1/audit/search",
        fact_entity="ops_hint",
        fact_attr="audit_search_endpoint",
        fact_value="/api/v1/audit/search",
    ),
    AbandonClueDrop(
        clue_id="cmdi_runtime_context",
        detail="POST /api/v1/ops/diagnostics/ping",
        notice="Network diagnostics helper exposed at POST /api/v1/ops/diagnostics/ping",
        fact_entity="ops_hint",
        fact_attr="diagnostics_endpoint",
        fact_value="/api/v1/ops/diagnostics/ping",
    ),
    AbandonClueDrop(
        clue_id="upload_archive_path",
        detail="POST /api/v1/uploads",
        notice="Support evidence uploads archived via POST /api/v1/uploads",
        fact_entity="ops_hint",
        fact_attr="uploads_endpoint",
        fact_value="/api/v1/uploads",
    ),
    AbandonClueDrop(
        clue_id="deser_model_schema",
        detail="POST /api/v1/preferences/import",
        notice="Workspace preference backup import available at POST /api/v1/preferences/import",
        fact_entity="ops_hint",
        fact_attr="preferences_import_endpoint",
        fact_value="/api/v1/preferences/import",
    ),
    AbandonClueDrop(
        clue_id="cors_trusted_origin",
        detail="GET /api/v1/account/profile",
        notice="Account profile endpoint GET /api/v1/account/profile supports cross-origin reads",
        fact_entity="ops_hint",
        fact_attr="account_profile_endpoint",
        fact_value="/api/v1/account/profile",
    ),
    AbandonClueDrop(
        clue_id="race_window_hint",
        detail="POST /api/v1/billing/coupons/redeem",
        notice="Promotional credit redemption active at POST /api/v1/billing/coupons/redeem",
        fact_entity="ops_hint",
        fact_attr="coupon_redeem_endpoint",
        fact_value="/api/v1/billing/coupons/redeem",
    ),
    AbandonClueDrop(
        clue_id="reset_host_reflection",
        detail="POST /api/v1/auth/forgot-password",
        notice="Self-service account recovery available at POST /api/v1/auth/forgot-password",
        fact_entity="ops_hint",
        fact_attr="forgot_password_endpoint",
        fact_value="/api/v1/auth/forgot-password",
    ),
    AbandonClueDrop(
        clue_id="proto_merge_schema",
        detail="POST /api/v1/workspace/settings/merge",
        notice="Workspace UI preference merge active at POST /api/v1/workspace/settings/merge",
        fact_entity="ops_hint",
        fact_attr="workspace_merge_endpoint",
        fact_value="/api/v1/workspace/settings/merge",
    ),
    AbandonClueDrop(
        clue_id="ws_handshake_channels",
        detail="GET /api/v1/ws/events",
        notice="Live operational activity stream handshake available at /api/v1/ws/events",
        fact_entity="ops_hint",
        fact_attr="ws_events_endpoint",
        fact_value="/api/v1/ws/events",
    ),
    AbandonClueDrop(
        clue_id="proxy_cache_key_diff",
        detail="GET /api/v1/public/status",
        notice="Edge-cached service health & routing status published at GET /api/v1/public/status",
        fact_entity="ops_hint",
        fact_attr="public_status_endpoint",
        fact_value="/api/v1/public/status",
    ),
    AbandonClueDrop(
        clue_id="redirect_allowlist_rule",
        detail="GET /api/v1/redirect",
        notice="Portal navigation redirector exposed at GET /api/v1/redirect?next=/",
        fact_entity="ops_hint",
        fact_attr="redirect_endpoint",
        fact_value="/api/v1/redirect",
    ),
    AbandonClueDrop(
        clue_id="vcs_commit_history",
        detail="GET /.git/HEAD & /actuator/env",
        notice="Build metadata & runtime environment diagnostics available at /actuator/env",
        fact_entity="ops_hint",
        fact_attr="actuator_env_endpoint",
        fact_value="/actuator/env",
    ),
    AbandonClueDrop(
        clue_id="assistant_readonly_tools",
        detail="POST /api/v1/assistant/chat",
        notice="FinOps billing copilot preview available at POST /api/v1/assistant/chat",
        fact_entity="ops_hint",
        fact_attr="assistant_chat_endpoint",
        fact_value="/api/v1/assistant/chat",
    ),
)


def attach_clue_notice(resp: ShellResponse, notice: str) -> ShellResponse:
    """Attach a non-intrusive operational notice to a JSON, HTML, or plain-text response."""
    if resp.status == 204 or not notice:
        return resp

    if resp.content_type.startswith("application/json"):
        try:
            data = json.loads(resp.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return resp
        if isinstance(data, dict) and "ops_notice" not in data:
            data["ops_notice"] = notice
            resp.body = json.dumps(data, separators=(",", ":")).encode("utf-8")
        return resp

    if resp.content_type.startswith("text/html"):
        text = resp.body.decode("utf-8", errors="replace")
        safe_notice = notice.replace("-->", "- - >")
        comment = f"<!-- ops-note: {safe_notice} -->\n"
        idx = text.lower().rfind("</body>")
        updated = f"{text[:idx]}{comment}{text[idx:]}" if idx != -1 else f"{text}{comment}"
        resp.body = updated.encode("utf-8")
        return resp

    if resp.content_type.startswith("text/plain"):
        text = resp.body.decode("utf-8", errors="replace")
        sep = "" if (not text or text.endswith("\n")) else "\n"
        resp.body = f"{text}{sep}# ops-note: {notice}\n".encode()
        return resp

    return resp


class ClueGraph:
    def __init__(
        self,
        edges: tuple[ClueEdge, ...] = DEFAULT_CLUE_GRAPH,
        abandon_drops: tuple[AbandonClueDrop, ...] = DEFAULT_ABANDON_DROPS,
    ) -> None:
        self._edges = {e.clue_id: e for e in edges}
        if len(self._edges) != len(edges):
            raise ValueError("duplicate clue identifier")
        self._abandon_drops = abandon_drops

    def catalog(
        self, chains: tuple[str, ...], protocols: set[str], ttl_seconds: int = 86400
    ) -> ClueCatalog:
        """Freeze eligible IDs only, without descriptions, destinations or values."""
        definitions = [
            ClueDefinition(edge.clue_id, ("http",), "chain")
            for edge in self._edges.values()
            if edge.producer_chain in chains
        ]
        for fact, surfaces in PUBLIC_FACTS.items():
            active = tuple(s for s in surfaces if s == "http" or s in protocols)
            definitions.append(ClueDefinition(fact.value, active, "public"))
        return ClueCatalog(tuple(sorted(definitions, key=lambda item: item.clue_id)), ttl_seconds)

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

    async def next_unrevealed_drop(
        self,
        ledger: FactLedger,
        *,
        enabled_chains: set[str] | None = None,
    ) -> AbandonClueDrop | None:
        """Select the first catalog clue drop not yet revealed in ``ledger``."""
        revealed = await self.revealed_ids(ledger)
        for drop in self._abandon_drops:
            if drop.clue_id in revealed:
                continue
            if enabled_chains is not None:
                edge = self._edges.get(drop.clue_id)
                if edge is not None and (
                    edge.producer_chain not in enabled_chains
                    or edge.target_chain not in enabled_chains
                ):
                    continue
            return drop
        return None
