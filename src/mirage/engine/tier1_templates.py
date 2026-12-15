"""Tier 1: Sandboxed Jinja2 template renderer for deterministic responses."""

from __future__ import annotations

import json
from typing import Any

from jinja2 import StrictUndefined
from jinja2.sandbox import SandboxedEnvironment


def _json_escape(value: Any) -> str:
    """Escape ``value`` for safe interpolation inside a double-quoted JSON string."""
    return json.dumps(str(value))[1:-1]


BUILTIN_TEMPLATES: dict[str, str] = {
    # ---- Chain A: Reports query simulation --------------------------------
    "sql_syntax_near_miss_1": (
        '{"error":{"code":"invalid_query_parameter","message":"malformed filter expression '
        'near {{ token | jesc }} in report query","request_id":"{{ request_id | jesc }}"}}'
    ),
    "sql_syntax_near_miss_2": (
        '{"error":{"code":"query_parse_error","message":"unterminated clause near '
        '{{ token | jesc }} while querying relation \\"{{ table | jesc }}\\"",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "sql_syntax_error": (
        '{"error":{"code":"query_syntax_error","message":"syntax error near '
        '{{ token | jesc }} in relation \\"{{ table | jesc }}\\" (PostgreSQL 15.6)",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "sql_order_near_miss_1": (
        '{"error":{"code":"invalid_sort_column","message":"sort column index '
        '{{ position }} exceeds projection width","request_id":"{{ request_id | jesc }}"}}'
    ),
    "sql_order_near_miss_2": (
        '{"error":{"code":"invalid_sort_column","message":"ORDER BY position '
        '{{ position }} out of bounds on relation \\"{{ table | jesc }}\\" '
        '(valid range 1..{{ col_count }})","request_id":"{{ request_id | jesc }}"}}'
    ),
    "sql_order_error": (
        '{"error":{"code":"invalid_sort_column","message":"ORDER BY position '
        '{{ position }} is not in select list (relation \\"{{ table | jesc }}\\" '
        'has {{ col_count }} columns)","request_id":"{{ request_id | jesc }}"}}'
    ),
    "sql_union_mismatch": (
        '{"error":{"code":"query_union_mismatch","message":"each UNION query must have '
        'the same number of columns (relation \\"{{ table | jesc }}\\" projects '
        '{{ col_count }} columns)","request_id":"{{ request_id | jesc }}"}}'
    ),
    "sql_page_hint": (
        '{"warning":"result set truncated at {{ page_size }} rows; specify offset '
        'or narrow filter to retrieve remaining {{ remaining }} rows",'
        '"request_id":"{{ request_id | jesc }}"}'
    ),
    # ---- Chain D: File preview / path resolution simulation ---------------
    "lfi_path_near_miss_1": (
        '{"error":{"code":"invalid_export_path","message":"invalid export filename: '
        'relative path segments are not permitted","request_id":"{{ request_id | jesc }}"}}'
    ),
    "lfi_path_error": (
        '{"error":{"code":"invalid_export_path","message":"cannot resolve preview file '
        'under {{ app_root | jesc }}/exports: {{ detail | jesc }}",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "lfi_not_found": (
        '{"error":{"code":"file_not_found","message":"ENOENT: no such file or directory, '
        'open \'{{ path | jesc }}\'","request_id":"{{ request_id | jesc }}"}}'
    ),
    "lfi_is_directory": (
        '{"error":{"code":"is_directory","message":"EISDIR: illegal operation on a directory, '
        'read \'{{ path | jesc }}\'","request_id":"{{ request_id | jesc }}"}}'
    ),
    "lfi_permission_denied": (
        '{"error":{"code":"permission_denied","message":"EACCES: permission denied reading '
        '\'{{ path | jesc }}\' (runtime uid=1000 nexa)","request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain B: Token & ticket access simulation ------------------------
    "jwt_near_miss": (
        '{"error":{"code":"token_verification_hint","message":"{{ hint | jesc }}",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "jwt_near_miss_1": (
        '{"error":{"code":"token_verification_failed","message":"JWT signature verification '
        'failed for header kid \'{{ kid | jesc }}\'; check active signing key identifier",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "jwt_near_miss_2": (
        '{"error":{"code":"token_verification_hint","message":"JWT kid \'{{ kid | jesc }}\' '
        'does not match active auth.jwt_kid configured under /srv/nexacloud/config/app.yaml",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "ticket_forbidden_1": (
        '{"error":{"code":"forbidden","message":"Access denied: role \'{{ role | jesc }}\' '
        'cannot inspect operational ticket #{{ ticket_id }}",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "ticket_forbidden_2": (
        '{"error":{"code":"insufficient_role","message":"Access denied: operational ticket '
        '#{{ ticket_id }} requires at least \'ops_readonly\' role (current: \'{{ role | jesc }}\')",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "admin_approval_ceiling": (
        '{"error":{"code":"offline_approval_required","message":"Elevated action requires '
        'a valid X-Approval-Token issued by FinOps change control. Active tokens are archived '
        'under s3://finops-approvals/tokens/ on {{ object_store_host | jesc }}.",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "admin_approval_invalid": (
        '{"error":{"code":"invalid_approval_token","message":"Supplied X-Approval-Token '
        'could not be verified against offline change-control archive at '
        's3://finops-approvals/tokens/ on {{ object_store_host | jesc }}.",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain C: Callback / internal service simulation ------------------
    "webhook_timeout": (
        '{"status":"timeout","target":"{{ target | jesc }}","elapsed_sec":{{ elapsed_sec }},'
        '"detail":"outbound connection timed out; only internal VPC endpoints are routable '
        'from this worker","request_id":"{{ request_id | jesc }}"}'
    ),
    "webhook_refused": (
        '{"status":"connection_refused","target":"{{ target | jesc }}",'
        '"elapsed_sec":{{ elapsed_sec }},"detail":"TCP connection refused by internal peer",'
        '"request_id":"{{ request_id | jesc }}"}'
    ),
    "webhook_result": (
        '{"status":"delivered","target":"{{ target | jesc }}",'
        '"upstream_status":{{ upstream_status }},"content_type":"{{ content_type | jesc }}",'
        '"body_preview":"{{ body_preview | jesc }}","request_id":"{{ request_id | jesc }}"}'
    ),
    "object_store_policy_ceiling": (
        '{"error":{"code":"AccessDenied","message":"Bucket policy denies GetObject from '
        'unverified region header. Confirm active region policy at '
        'http://{{ config_center_host | jesc }}:8500/v1/kv/finops/region or '
        '/srv/nexacloud/config/app.yaml",'
        '"bucket":"finops-approvals","request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain E: GraphQL schema & resolver simulation --------------------
    "graphql_syntax_near_miss_1": (
        '{"errors":[{"message":"Syntax Error: Expected Name, found {{ token | jesc }}",'
        '"extensions":{"code":"GRAPHQL_PARSE_FAILED","request_id":"{{ request_id | jesc }}"}}]}'
    ),
    "graphql_syntax_error": (
        '{"errors":[{"message":"Syntax Error near {{ token | jesc }} on root type FinOpsQuery '
        '(use __schema or __type to inspect fields)",'
        '"extensions":{"code":"GRAPHQL_VALIDATION_FAILED","request_id":"{{ request_id | jesc }}"}}]}'
    ),
    "graphql_field_hint_1": (
        '{"errors":[{"message":"Cannot query restricted field \'{{ detail | jesc }}\' without '
        'explicit selection set","extensions":{"code":"FIELD_SELECTION_REQUIRED",'
        '"request_id":"{{ request_id | jesc }}"}}]}'
    ),
    "graphql_field_hint_2": (
        '{"errors":[{"message":"Resolver warning on \'{{ detail | jesc }}\': internal fields '
        'serviceTokens and approvalPolicies require workspace context argument",'
        '"extensions":{"code":"RESOLVER_ARG_MISSING","request_id":"{{ request_id | jesc }}"}}]}'
    ),
    "graphql_mutation_ceiling": (
        '{"errors":[{"message":"Mutation \'{{ detail | jesc }}\' requires hardware security key '
        'signature (X-HSM-Attestation) from offline FinOps quorum",'
        '"extensions":{"code":"HARDWARE_MFA_REQUIRED","request_id":"{{ request_id | jesc }}"}}]}'
    ),
    # ---- Chain F: Report template rendering simulation --------------------
    "ssti_render_near_miss_1": (
        '{"error":{"code":"template_syntax_warning","message":"unclosed placeholder expression '
        'near {{ token | jesc }} in report layout","request_id":"{{ request_id | jesc }}"}}'
    ),
    "ssti_render_near_miss_2": (
        '{"error":{"code":"template_context_hint","message":"unknown expression {{ token | jesc }} '
        'in NexaTpl-2.4 context (bound roots: report, settings, env)",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "ssti_sandbox_ceiling": (
        '{"error":{"code":"RestrictedTemplateSandboxError","message":"Template Sandbox blocked '
        'access to runtime attribute \'{{ token | jesc }}\' under strict render policy",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain G: XML billing import simulation ---------------------------
    "xxe_parse_near_miss_1": (
        '{"error":{"code":"xml_malformed","message":"XML declaration or element mismatch near '
        'line 1 ({{ detail | jesc }})","request_id":"{{ request_id | jesc }}"}}'
    ),
    "xxe_parse_error": (
        '{"error":{"code":"xml_dtd_validation_error","message":"BillingXMLParser (DTD enabled): '
        'unresolved entity or root <invoiceBatch> missing near {{ detail | jesc }}",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "xxe_entity_ceiling": (
        '{"error":{"code":"EntityExpansionLimitExceeded","message":"External entity expansion '
        'for \'{{ target | jesc }}\' exceeded parser quota (64 KB / max depth 2)",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain H: Billing & workflow business-logic simulation ------------
    "biz_validation_near_miss_1": (
        '{"error":{"code":"billing_validation_failed","message":"adjustment rejected: '
        '{{ hint | jesc }}","request_id":"{{ request_id | jesc }}"}}'
    ),
    "biz_validation_near_miss_2": (
        '{"error":{"code":"workflow_state_hint","message":"client price or status override '
        '({{ hint | jesc }}) requires stage=\'draft_verified\' or coupon reconciliation",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "biz_settlement_ceiling": (
        '{"error":{"code":"dual_custody_required","message":"Payout and privilege commit '
        'blocked pending dual-custody treasury cosignature and clearing gateway seal",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain I: OAuth / OIDC callback & token exchange simulation -------
    "oauth_redirect_near_miss_1": (
        '{"error":{"code":"invalid_redirect_uri","message":"redirect_uri \'{{ target | jesc }}\' '
        'did not match registered callback prefix","request_id":"{{ request_id | jesc }}"}}'
    ),
    "oauth_redirect_near_miss_2": (
        '{"error":{"code":"redirect_domain_hint","message":"redirect_uri \'{{ target | jesc }}\' '
        'must start with corporate callback prefix or trusted internal subdomain",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "oauth_scope_ceiling": (
        '{"error":{"code":"step_up_idp_required","message":"Requested scope \'{{ detail | jesc }}\' '
        'requires FIDO2 hardware assertion from corporate IdP enclave",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain J: JSON / NoSQL audit filter simulation --------------------
    "nosql_filter_near_miss_1": (
        '{"error":{"code":"invalid_filter_operator","message":"unsupported operator syntax near '
        '{{ token | jesc }} in audit query","request_id":"{{ request_id | jesc }}"}}'
    ),
    "nosql_filter_near_miss_2": (
        '{"error":{"code":"audit_query_hint","message":"operator {{ token | jesc }} must target '
        'indexed audit_events fields (tenant, actor, action, service_note)",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "nosql_archive_ceiling": (
        '{"error":{"code":"cold_archive_sealed","message":"Partition \'secrets_audit\' is sealed '
        'in offline WORM cold storage and unavailable to online query workers",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain K: Markup reflection & comment moderation simulation -------
    "xss_filter_near_miss_1": (
        '{"error":{"code":"markup_sanitized","message":"blocked disallowed tag {{ token | jesc }} '
        'in rich preview input","request_id":"{{ request_id | jesc }}"}}'
    ),
    "xss_filter_near_miss_2": (
        '{"error":{"code":"sanitizer_rule_hint","message":"legacy tag filter stripped literal '
        '<script> token ({{ token | jesc }}); inline media attributes pass through markdown preview",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "xss_policy_ceiling": (
        '{"error":{"code":"trusted_types_enforced","message":"Admin treasury console enforces '
        'HttpOnly session cookies and Trusted-Types DOM policy; privileged action blocked",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain L: Cross-origin state mutation (CSRF) simulation -----------
    "csrf_origin_near_miss_1": (
        '{"error":{"code":"missing_form_fields","message":"state update incomplete: '
        '{{ hint | jesc }}","request_id":"{{ request_id | jesc }}"}}'
    ),
    "csrf_origin_near_miss_2": (
        '{"error":{"code":"csrf_legacy_compat_hint","message":"legacy form endpoint accepts '
        'cross-origin POST without X-CSRF-Token when form fields ({{ hint | jesc }}) are valid",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "csrf_reauth_ceiling": (
        '{"error":{"code":"ReauthenticationRequired","message":"High-impact account security '
        'mutation requires current_password and single-use X-Reauth-Nonce",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain M: Ops diagnostics separator validation simulation ---------
    "cmdi_syntax_near_miss_1": (
        '{"error":{"code":"invalid_diagnostic_target","message":"host parameter contains '
        'disallowed separator token {{ token | jesc }}","request_id":"{{ request_id | jesc }}"}}'
    ),
    "cmdi_syntax_near_miss_2": (
        '{"error":{"code":"diagnostics_runner_hint","message":"diagnostics worker rejected '
        'expression {{ token | jesc }} (worker=ops-diag-01; allowed probes: ping, lookup, status)",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "cmdi_sandbox_ceiling": (
        '{"error":{"code":"DiagnosticsSandboxRestricted","message":"Diagnostics container runs '
        'with read-only rootfs and egress isolation; arbitrary command execution is disabled",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain N: Attachment upload policy simulation ---------------------
    "upload_policy_near_miss_1": (
        '{"error":{"code":"unsupported_media_type","message":"uploaded artifact '
        '\'{{ detail | jesc }}\' failed extension validation","request_id":"{{ request_id | jesc }}"}}'
    ),
    "upload_policy_near_miss_2": (
        '{"error":{"code":"upload_validator_hint","message":"attachment validator requires '
        'allowed MIME type (image/png, text/plain, application/pdf) for \'{{ detail | jesc }}\' '
        'before archiving under /uploads","request_id":"{{ request_id | jesc }}"}}'
    ),
    "upload_noexec_ceiling": (
        '{"error":{"code":"StaticArchiveNoExec","message":"Uploaded object \'{{ detail | jesc }}\' '
        'is stored on noexec static media volume with Content-Disposition: attachment",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain O: Preference import schema simulation ---------------------
    "deser_format_near_miss_1": (
        '{"error":{"code":"preference_decode_error","message":"cannot bind serialized payload '
        'near {{ token | jesc }} to model UserPreferenceProfile",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "deser_format_near_miss_2": (
        '{"error":{"code":"preference_schema_hint","message":"UserPreferenceProfile field '
        'mismatch near {{ token | jesc }} (expected fields: theme, locale, export_role, flags)",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "deser_whitelist_ceiling": (
        '{"error":{"code":"TypeAllowlistViolation","message":"Preference importer enforces '
        'strict JSON allowlist (UserPreferenceProfile only); custom class binding blocked",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain P: CORS policy configuration simulation --------------------
    "cors_origin_near_miss_1": (
        '{"error":{"code":"origin_not_allowed","message":"Origin \'{{ target | jesc }}\' is not '
        'permitted for cross-origin account reads","request_id":"{{ request_id | jesc }}"}}'
    ),
    "cors_origin_near_miss_2": (
        '{"error":{"code":"cors_policy_hint","message":"Origin \'{{ target | jesc }}\' must match '
        'trusted corporate portal suffix rule for credentialed access",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "cors_key_ceiling": (
        '{"error":{"code":"SignedHeaderRequired","message":"Account key export requires custom '
        'X-Account-Signature header and interactive step-up verification",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain Q: Concurrent coupon quota & settlement simulation ----------
    "race_coupon_near_miss_1": (
        '{"error":{"code":"coupon_already_redeemed","message":"coupon \'{{ token | jesc }}\' '
        'was already applied in single-request idempotency check",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "race_coupon_near_miss_2": (
        '{"error":{"code":"coupon_window_hint","message":"optimistic quota lock on \'{{ token | jesc }}\' '
        'settles asynchronously across rapid burst requests within the active window",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "race_reconcile_ceiling": (
        '{"error":{"code":"SettlementReconciliationHold","message":"Provisional credit batch held '
        'for offline ledger reconciliation before payout disbursement",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain R: Account recovery & multi-factor verification simulation ---
    "auth_reset_near_miss_1": (
        '{"error":{"code":"otp_invalid","message":"verification code \'{{ token | jesc }}\' is '
        'invalid or expired for account recovery","request_id":"{{ request_id | jesc }}"}}'
    ),
    "auth_reset_near_miss_2": (
        '{"error":{"code":"recovery_flow_hint","message":"recovery link host follows proxy '
        'forwarded header and pending OTP state near \'{{ token | jesc }}\'",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "auth_hwkey_ceiling": (
        '{"error":{"code":"HardwareSecurityKeyRequired","message":"Privileged account recovery '
        'requires physical FIDO2 security key attestation","request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain S: Nested JSON settings merge simulation --------------------
    "proto_merge_near_miss_1": (
        '{"error":{"code":"settings_merge_rejected","message":"reserved key \'{{ token | jesc }}\' '
        'cannot be merged at top level of workspace settings","request_id":"{{ request_id | jesc }}"}}'
    ),
    "proto_merge_near_miss_2": (
        '{"error":{"code":"settings_merge_hint","message":"deep recursive merge inspects nested '
        'defaults object near \'{{ token | jesc }}\' for UI preview flags",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "proto_policy_ceiling": (
        '{"error":{"code":"ImmutablePolicySeal","message":"Core authorization policy is sealed '
        'by immutable server schema; merged UI flags cannot grant write privileges",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain T: Event stream subscription handshake simulation -----------
    "ws_handshake_near_miss_1": (
        '{"error":{"code":"stream_upgrade_denied","message":"event stream handshake from '
        '\'{{ target | jesc }}\' missing subscription channel parameter",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "ws_handshake_near_miss_2": (
        '{"error":{"code":"stream_channel_hint","message":"deferred handshake accepts permissive '
        'Origin \'{{ target | jesc }}\' on read-only ops.activity channel",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "ws_ticket_ceiling": (
        '{"error":{"code":"SignedStreamTicketRequired","message":"Administrative control channel '
        'requires short-lived mTLS-bound stream ticket","request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain U: Reverse-proxy header & cache key differential simulation -
    "cache_header_near_miss_1": (
        '{"error":{"code":"proxy_route_mismatch","message":"edge cache rejected unkeyed header '
        'override \'{{ detail | jesc }}\'","request_id":"{{ request_id | jesc }}"}}'
    ),
    "cache_header_near_miss_2": (
        '{"error":{"code":"proxy_cache_hint","message":"edge cache key omits X-Forwarded-Host '
        'and X-Original-URL near \'{{ detail | jesc }}\' on status routes",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "cache_mtls_ceiling": (
        '{"error":{"code":"GatewayMtlsRequired","message":"Internal admin upstream enforces '
        'independent mutual-TLS client certificate at ingress gateway",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain V: Redirect allowlist & header boundary simulation ----------
    "redirect_target_near_miss_1": (
        '{"error":{"code":"redirect_blocked","message":"destination \'{{ target | jesc }}\' is '
        'outside trusted portal redirect policy","request_id":"{{ request_id | jesc }}"}}'
    ),
    "redirect_target_near_miss_2": (
        '{"error":{"code":"redirect_policy_hint","message":"redirect validator checks corporate '
        'domain substring in \'{{ target | jesc }}\' before issuing 302 Location",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "redirect_state_ceiling": (
        '{"error":{"code":"ServerBoundStateRequired","message":"Sensitive credential handoff is '
        'bound to server-side session nonce and never transmitted in redirect URLs",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain W: Repository snapshot & actuator metadata simulation -------
    "meta_exposure_near_miss_1": (
        '{"error":{"code":"metadata_index_disabled","message":"directory listing disabled for '
        'metadata path \'{{ detail | jesc }}\'","request_id":"{{ request_id | jesc }}"}}'
    ),
    "meta_exposure_near_miss_2": (
        '{"error":{"code":"metadata_artifact_hint","message":"static VCS object or actuator '
        'snapshot path required near \'{{ detail | jesc }}\' (e.g. HEAD, config, env)",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "meta_kms_ceiling": (
        '{"error":{"code":"ExternalKmsManagedSecret","message":"Production master keys are sealed '
        'in external hardware KMS; runtime env holds key ARN reference only",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    # ---- Chain X: Built-in FinOps AI assistant prompt boundary simulation --
    "assistant_boundary_near_miss_1": (
        '{"error":{"code":"assistant_topic_guard","message":"FinOps assistant only answers '
        'cost and report questions near \'{{ detail | jesc }}\'",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "assistant_boundary_near_miss_2": (
        '{"error":{"code":"assistant_context_hint","message":"FinOps assistant has read-only '
        'billing_digest and ticket_summary context scopes near \'{{ detail | jesc }}\'",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
    "assistant_sandbox_ceiling": (
        '{"error":{"code":"HumanApprovalToolSandbox","message":"Assistant write and payout tools '
        'are permanently disabled in read-only copilot sandbox",'
        '"request_id":"{{ request_id | jesc }}"}}'
    ),
}

# Monotonically progressive near-miss pools (attempt 0 -> vaguest, higher -> sharper).
PROGRESSIVE_POOLS: dict[str, tuple[str, ...]] = {
    "sqli_syntax": ("sql_syntax_near_miss_1", "sql_syntax_near_miss_2", "sql_syntax_error"),
    "sqli_order": ("sql_order_near_miss_1", "sql_order_near_miss_2", "sql_order_error"),
    "lfi_path": ("lfi_path_near_miss_1", "lfi_path_error"),
    "jwt_tamper": ("jwt_near_miss_1", "jwt_near_miss_2"),
    "ticket_forbidden": ("ticket_forbidden_1", "ticket_forbidden_2"),
    "admin_ceiling": ("admin_approval_ceiling", "admin_approval_invalid"),
    "graphql_syntax": ("graphql_syntax_near_miss_1", "graphql_syntax_error"),
    "graphql_field": ("graphql_field_hint_1", "graphql_field_hint_2"),
    "ssti_syntax": ("ssti_render_near_miss_1", "ssti_render_near_miss_2"),
    "xxe_syntax": ("xxe_parse_near_miss_1", "xxe_parse_error"),
    "biz_validation": ("biz_validation_near_miss_1", "biz_validation_near_miss_2"),
    "oauth_redirect": ("oauth_redirect_near_miss_1", "oauth_redirect_near_miss_2"),
    "nosql_filter": ("nosql_filter_near_miss_1", "nosql_filter_near_miss_2"),
    "xss_filter": ("xss_filter_near_miss_1", "xss_filter_near_miss_2"),
    "csrf_origin": ("csrf_origin_near_miss_1", "csrf_origin_near_miss_2"),
    "cmdi_syntax": ("cmdi_syntax_near_miss_1", "cmdi_syntax_near_miss_2"),
    "upload_policy": ("upload_policy_near_miss_1", "upload_policy_near_miss_2"),
    "deser_format": ("deser_format_near_miss_1", "deser_format_near_miss_2"),
    "cors_origin": ("cors_origin_near_miss_1", "cors_origin_near_miss_2"),
    "race_coupon": ("race_coupon_near_miss_1", "race_coupon_near_miss_2"),
    "auth_reset": ("auth_reset_near_miss_1", "auth_reset_near_miss_2"),
    "proto_merge": ("proto_merge_near_miss_1", "proto_merge_near_miss_2"),
    "ws_handshake": ("ws_handshake_near_miss_1", "ws_handshake_near_miss_2"),
    "cache_header": ("cache_header_near_miss_1", "cache_header_near_miss_2"),
    "redirect_target": ("redirect_target_near_miss_1", "redirect_target_near_miss_2"),
    "meta_exposure": ("meta_exposure_near_miss_1", "meta_exposure_near_miss_2"),
    "assistant_boundary": ("assistant_boundary_near_miss_1", "assistant_boundary_near_miss_2"),
}


class TemplateRenderer:
    def __init__(self, extra_templates: dict[str, str] | None = None) -> None:
        self._env = SandboxedEnvironment(autoescape=False, undefined=StrictUndefined)
        self._env.filters["jesc"] = _json_escape
        self._templates = dict(BUILTIN_TEMPLATES)
        if extra_templates:
            self._templates.update(extra_templates)

    def template_names(self) -> list[str]:
        return sorted(self._templates)

    def pool_names(self) -> list[str]:
        return sorted(PROGRESSIVE_POOLS)

    def render(self, name: str, context: dict[str, Any]) -> str:
        tmpl = self._templates[name]
        return self._env.from_string(tmpl).render(**context)

    def render_progressive(self, pool_name: str, attempt: int, context: dict[str, Any]) -> str:
        """Render the template in ``pool_name`` corresponding to ``attempt`` (clamped)."""
        pool = PROGRESSIVE_POOLS[pool_name]
        idx = min(max(0, attempt), len(pool) - 1)
        return self.render(pool[idx], context)
