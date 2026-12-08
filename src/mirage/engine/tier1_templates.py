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
}

# Monotonically progressive near-miss pools (attempt 0 -> vaguest, higher -> sharper).
PROGRESSIVE_POOLS: dict[str, tuple[str, ...]] = {
    "sqli_syntax": ("sql_syntax_near_miss_1", "sql_syntax_near_miss_2", "sql_syntax_error"),
    "sqli_order": ("sql_order_near_miss_1", "sql_order_near_miss_2", "sql_order_error"),
    "lfi_path": ("lfi_path_near_miss_1", "lfi_path_error"),
    "jwt_tamper": ("jwt_near_miss_1", "jwt_near_miss_2"),
    "ticket_forbidden": ("ticket_forbidden_1", "ticket_forbidden_2"),
    "admin_ceiling": ("admin_approval_ceiling", "admin_approval_invalid"),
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
