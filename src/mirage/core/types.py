"""Core domain types and enumerations shared across Mirage layers."""

from __future__ import annotations

from typing import Literal

from mirage.core.compat import StrEnum

WafMode = Literal["off", "permissive", "balanced", "strict"]
JobKind = Literal["report_export", "batch_review", "diagnostic_snapshot", "config_rebuild"]
PolymorphicIndustry = Literal["auto", "finops", "healthtech", "saas_crm", "iot_ops"]
CanaryStyle = Literal["legacy", "stealth"]
ErrorStyle = Literal["auto", "envelope", "rfc7807", "flat"]


class ProtocolName(StrEnum):
    REDIS = "redis"
    MEMCACHED = "memcached"
    MQ = "mq"
    SSH = "ssh"
    POSTGRES = "postgres"
    CLOUD = "cloud"
    MCP = "mcp"


class DeploymentMode(StrEnum):
    STANDALONE = "standalone"
    PROXY = "proxy"


class SeedScope(StrEnum):
    DEPLOYMENT = "deployment"
    SESSION = "session"


class EngagementState(StrEnum):
    SURFACE_RECON = "SURFACE_RECON"
    TRIPWIRE_TRIGGERED = "TRIPWIRE_TRIGGERED"
    STAGE1_DISCOVERY = "STAGE1_DISCOVERY"
    STAGE2_INTERACTION = "STAGE2_INTERACTION"
    STAGE3_ESCALATION_LOOP = "STAGE3_ESCALATION_LOOP"
    CANARY_REUSED = "CANARY_REUSED"
    DORMANT = "DORMANT"


class Role(StrEnum):
    ANONYMOUS = "anonymous"
    VIEWER = "viewer"
    OPS_READONLY = "ops_readonly"
    OPS_APPROVAL_REQUIRED = "ops_approval_required"


class Intent(StrEnum):
    NORMAL = "NORMAL"
    RECON_PATH = "RECON_PATH"
    SQL_SYNTAX_PROBE = "SQL_SYNTAX_PROBE"
    SQL_STRUCTURE_PROBE = "SQL_STRUCTURE_PROBE"
    SQL_EXTRACTION = "SQL_EXTRACTION"
    PATH_TRAVERSAL = "PATH_TRAVERSAL"
    TOKEN_TAMPER = "TOKEN_TAMPER"
    OBJECT_ENUM = "OBJECT_ENUM"
    URL_FETCH_INTERNAL = "URL_FETCH_INTERNAL"
    URL_FETCH_EXTERNAL = "URL_FETCH_EXTERNAL"
    CRED_REUSE = "CRED_REUSE"
    PROMPT_INJECTION = "PROMPT_INJECTION"
    HONEYPOT_PROBE = "HONEYPOT_PROBE"
    GRAPHQL_PROBE = "GRAPHQL_PROBE"
    TEMPLATE_INJECTION = "TEMPLATE_INJECTION"
    XML_ENTITY_PROBE = "XML_ENTITY_PROBE"
    BIZ_LOGIC_ABUSE = "BIZ_LOGIC_ABUSE"
    OAUTH_FLOW_PROBE = "OAUTH_FLOW_PROBE"
    NOSQL_OPERATOR_PROBE = "NOSQL_OPERATOR_PROBE"
    XSS_PROBE = "XSS_PROBE"
    CSRF_PROBE = "CSRF_PROBE"
    CMDI_PROBE = "CMDI_PROBE"
    FILE_UPLOAD_PROBE = "FILE_UPLOAD_PROBE"
    DESERIALIZATION_PROBE = "DESERIALIZATION_PROBE"
    CORS_PROBE = "CORS_PROBE"
    RACE_CONDITION_PROBE = "RACE_CONDITION_PROBE"
    AUTH_RESET_PROBE = "AUTH_RESET_PROBE"
    PROTO_MERGE_PROBE = "PROTO_MERGE_PROBE"
    WS_STREAM_PROBE = "WS_STREAM_PROBE"
    CACHE_HEADER_PROBE = "CACHE_HEADER_PROBE"
    OPEN_REDIRECT_PROBE = "OPEN_REDIRECT_PROBE"
    METADATA_EXPOSURE_PROBE = "METADATA_EXPOSURE_PROBE"
    ASSISTANT_PROMPT_PROBE = "ASSISTANT_PROMPT_PROBE"


class ResponseTier(StrEnum):
    TIER1_TEMPLATE = "tier1_template"
    TIER2_SIM = "tier2_sim"
    TIER3_LLM = "tier3_llm"
    TIER3_CACHE = "tier3_cache"
    FALLBACK = "fallback"
    PROXY = "proxy"


class CanaryKind(StrEnum):
    PASSWORD = "password"
    JWT = "jwt"
    API_KEY = "api_key"
    CLOUD_CRED = "cloud_cred"
    DB_DSN = "db_dsn"
    INTERNAL_HOST = "internal_host"
    FILE_MARKER = "file_marker"
    HONEY_FLAG = "honey_flag"


class EventType(StrEnum):
    REQUEST_RECEIVED = "request.received"
    RESPONSE_SENT = "response.sent"
    WAF_BLOCKED = "waf.blocked"
    POLICY_UPDATED = "policy.updated"
    DIRECTOR_REVIEWED = "director.reviewed"
    JOB_CREATED = "job.created"
    JOB_STATE_CHANGED = "job.state_changed"
    JOBS_CLEANED = "jobs.cleaned"
    PROTOCOL_CONNECTED = "protocol.connected"
    PROTOCOL_COMMAND = "protocol.command"
    PROTOCOL_CEILING_HIT = "protocol.ceiling_hit"
    TRIPWIRE_HIT = "tripwire.hit"
    RISK_UPDATED = "risk.updated"
    SESSION_CREATED = "session.created"
    SESSION_STATE_CHANGED = "session.state_changed"
    INTENT_CLASSIFIED = "intent.classified"
    CHAIN_STAGE_ENTERED = "chain.stage_entered"
    CHAIN_NEAR_MISS = "chain.near_miss"
    CLUE_REVEALED = "clue.revealed"
    CLUE_OBSERVED = "clue.observed"
    CLUE_REVOKED = "clue.revoked"
    CANARY_ISSUED = "canary.issued"
    CANARY_REUSED = "canary.reused"
    LLM_CALLED = "llm.called"
    LLM_CACHE_HIT = "llm.cache_hit"
    CONSISTENCY_CONFLICT = "consistency.conflict"
    AGENT_SUSPICION_SIGNAL = "agent.suspicion_signal"
    AGENT_ABANDON_SUSPECTED = "agent.abandon_suspected"
    ANTI_FP_PROBE_DETECTED = "anti_fp.probe_detected"
