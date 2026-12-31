"""Industry persona dictionaries for seed-driven polymorphic facades."""

from __future__ import annotations

from dataclasses import dataclass

from mirage.core.types import ErrorStyle


@dataclass(frozen=True, slots=True)
class IndustryTemplate:
    industry: str
    brands: tuple[str, ...]
    domain_suffixes: tuple[str, ...]
    api_prefixes: tuple[str, ...]
    cookie_names: tuple[str, ...]
    server_headers: tuple[str, ...]
    default_error_style: ErrorStyle
    # Canonical sub-route (relative to /api/v1) -> external sub-route (relative to api_prefix)
    api_routes: tuple[tuple[str, str], ...]
    # Non-/api/v1 top-level canonical prefix -> external prefix
    top_routes: tuple[tuple[str, str], ...]
    # Optional response hint field aliases (canonical -> external)
    field_aliases: tuple[tuple[str, str], ...]


INDUSTRY_TEMPLATES: dict[str, IndustryTemplate] = {
    "finops": IndustryTemplate(
        industry="finops",
        brands=("Valence Ledger Cloud", "Quanta Treasury Ops", "Strata CostOps"),
        domain_suffixes=("ledger-core.internal", "treasury-mesh.local", "costops.corp"),
        api_prefixes=("/api/v2", "/fin/v1", "/console/api"),
        cookie_names=("vl_sid", "qt_sess", "sc_sid"),
        server_headers=("nginx/1.26.1", "envoy", "nginx/1.25.4"),
        default_error_style="envelope",
        api_routes=(
            ("/ops/diagnostics", "/platform/probes"),
            ("/integrations/webhooks", "/connectors/callbacks"),
            ("/account/api-tokens", "/member/service-keys"),
            ("/billing/coupons", "/settlement/vouchers"),
            ("/billing", "/settlement"),
            ("/budgets", "/allocations"),
            ("/reports", "/ledgers"),
            ("/tickets", "/cases"),
            ("/account", "/member"),
            ("/uploads", "/documents"),
            ("/download", "/export-file"),
            ("/assistant", "/advisor"),
            ("/ws/events", "/stream/events"),
            ("/public/status", "/edge/status"),
            ("/audit", "/journal"),
            ("/auth", "/identity"),
            ("/admin", "/governance"),
            ("/search", "/query"),
            ("/graphql", "/gql"),
            ("/me", "/whoami"),
            ("/health", "/ping"),
            ("/openapi.json", "/schema.json"),
        ),
        top_routes=(
            ("/uploads", "/documents"),
            ("/actuator", "/internal/metrics"),
        ),
        field_aliases=(
            ("workflow_state_hint", "settlement_guard_notice"),
            ("diagnostics_runner_hint", "probe_executor_notice"),
            ("rewrite_header_hint", "edge_routing_notice"),
        ),
    ),
    "healthtech": IndustryTemplate(
        industry="healthtech",
        brands=("Aegis Clinical Hub", "VeroMed Care Portal", "Helix EHR Gateway"),
        domain_suffixes=("med-mesh.local", "clinical-net.internal", "ehr-core.corp"),
        api_prefixes=("/ehr/v2", "/clinical/api", "/v2/care"),
        cookie_names=("eh_sid", "vm_sess", "hx_sid"),
        server_headers=("openresty/1.25.3", "Apache/2.4.58", "nginx/1.26.0"),
        default_error_style="rfc7807",
        api_routes=(
            ("/ops/diagnostics", "/hl7/probe"),
            ("/integrations/webhooks", "/fhir/subscriptions"),
            ("/account/api-tokens", "/clinician/keys"),
            ("/billing/coupons", "/claims/adjustments"),
            ("/billing", "/claims"),
            ("/budgets", "/coverage"),
            ("/reports", "/records"),
            ("/tickets", "/referrals"),
            ("/account", "/clinician"),
            ("/uploads", "/attachments"),
            ("/download", "/chart-export"),
            ("/assistant", "/triage-ai"),
            ("/ws/events", "/stream/vitals"),
            ("/public/status", "/status/edge"),
            ("/audit", "/hipaa-log"),
            ("/auth", "/sso"),
            ("/admin", "/director"),
            ("/search", "/lookup"),
            ("/graphql", "/fhir-gql"),
            ("/me", "/profile-self"),
            ("/health", "/liveness"),
            ("/openapi.json", "/spec.json"),
        ),
        top_routes=(
            ("/uploads", "/attachments"),
            ("/actuator", "/ops/telemetry"),
        ),
        field_aliases=(
            ("workflow_state_hint", "claim_adjudication_notice"),
            ("diagnostics_runner_hint", "hl7_worker_notice"),
            ("rewrite_header_hint", "gateway_route_notice"),
        ),
    ),
    "saas_crm": IndustryTemplate(
        industry="saas_crm",
        brands=("Kestrel Revenue Suite", "Looma Desk Cloud", "Orbit Workspace CRM"),
        domain_suffixes=("crm-edge.internal", "desk-cloud.local", "revops.internal"),
        api_prefixes=("/rest/v3", "/crm/api/v2", "/gw/v1"),
        cookie_names=("kr_session", "lm_sid", "orb_sid"),
        server_headers=("cloudflare", "nginx/1.25.4", "envoy"),
        default_error_style="flat",
        api_routes=(
            ("/ops/diagnostics", "/sync/diag"),
            ("/integrations/webhooks", "/apps/hooks"),
            ("/account/api-tokens", "/workspace/tokens"),
            ("/billing/coupons", "/subscriptions/promos"),
            ("/billing", "/subscriptions"),
            ("/budgets", "/quotas"),
            ("/reports", "/pipelines"),
            ("/tickets", "/deals"),
            ("/account", "/workspace"),
            ("/uploads", "/assets"),
            ("/download", "/asset-fetch"),
            ("/assistant", "/copilot"),
            ("/ws/events", "/live/feed"),
            ("/public/status", "/edge/health"),
            ("/audit", "/activity-log"),
            ("/auth", "/oauth2"),
            ("/admin", "/org-admin"),
            ("/search", "/find"),
            ("/graphql", "/graph"),
            ("/me", "/self"),
            ("/health", "/ready"),
            ("/openapi.json", "/openapi-v3.json"),
        ),
        top_routes=(
            ("/uploads", "/assets"),
            ("/actuator", "/debug/runtime"),
        ),
        field_aliases=(
            ("workflow_state_hint", "subscription_rule_notice"),
            ("diagnostics_runner_hint", "sync_probe_notice"),
            ("rewrite_header_hint", "proxy_forward_notice"),
        ),
    ),
    "iot_ops": IndustryTemplate(
        industry="iot_ops",
        brands=("GridPulse Telemetry", "NodeForge SCADA Ops", "VoltMesh Fleet Console"),
        domain_suffixes=("grid-ops.corp", "fleet-mesh.internal", "scada-edge.local"),
        api_prefixes=("/fleet/v1", "/edge/api/v2", "/ops/v2"),
        cookie_names=("gp_sid", "nf_session", "vm_ops_sid"),
        server_headers=("haproxy-edge", "nginx/1.24.0", "openresty/1.25.3"),
        default_error_style="envelope",
        api_routes=(
            ("/ops/diagnostics", "/nodes/diag"),
            ("/integrations/webhooks", "/telemetry/sinks"),
            ("/account/api-tokens", "/operator/certs"),
            ("/billing/coupons", "/metering/credits"),
            ("/billing", "/metering"),
            ("/budgets", "/thresholds"),
            ("/reports", "/telemetry-logs"),
            ("/tickets", "/incidents"),
            ("/account", "/operator"),
            ("/uploads", "/firmware-blobs"),
            ("/download", "/firmware-get"),
            ("/assistant", "/fleet-advisor"),
            ("/ws/events", "/bus/events"),
            ("/public/status", "/gateway/status"),
            ("/audit", "/command-log"),
            ("/auth", "/iam"),
            ("/admin", "/control-plane"),
            ("/search", "/discover"),
            ("/graphql", "/mesh-gql"),
            ("/me", "/operator-self"),
            ("/health", "/heartbeat"),
            ("/openapi.json", "/api-spec.json"),
        ),
        top_routes=(
            ("/uploads", "/firmware-blobs"),
            ("/actuator", "/node/actuator"),
        ),
        field_aliases=(
            ("workflow_state_hint", "metering_guard_notice"),
            ("diagnostics_runner_hint", "node_probe_notice"),
            ("rewrite_header_hint", "edge_upstream_notice"),
        ),
    ),
}

INDUSTRY_ORDER: tuple[str, ...] = ("finops", "healthtech", "saas_crm", "iot_ops")
