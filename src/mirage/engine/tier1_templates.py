"""Tier 1: Sandboxed Jinja2 template renderer for deterministic responses."""

from __future__ import annotations

from typing import Any

from jinja2 import StrictUndefined
from jinja2.sandbox import SandboxedEnvironment

BUILTIN_TEMPLATES: dict[str, str] = {
    "sql_syntax_error": (
        '{"error":{"code":"query_syntax_error","message":"syntax error near '
        '{{ token }} in relation \\"{{ table }}\\" (PostgreSQL 15.6)","request_id":"{{ request_id }}"}}'
    ),
    "sql_order_error": (
        '{"error":{"code":"invalid_sort_column","message":"ORDER BY position '
        '{{ position }} is not in select list (relation \\"{{ table }}\\" has {{ col_count }} columns)",'
        '"request_id":"{{ request_id }}"}}'
    ),
    "lfi_path_error": (
        '{"error":{"code":"invalid_export_path","message":"cannot resolve preview file '
        'under {{ app_root }}/exports: {{ detail }}","request_id":"{{ request_id }}"}}'
    ),
    "jwt_near_miss": (
        '{"error":{"code":"token_verification_hint","message":"{{ hint }}",'
        '"request_id":"{{ request_id }}"}}'
    ),
    "admin_approval_ceiling": (
        '{"error":{"code":"offline_approval_required","message":"Elevated action requires '
        'a valid X-Approval-Token issued by FinOps change control. Active tokens are archived '
        'under s3://finops-approvals/tokens/ on {{ object_store_host }}.",'
        '"request_id":"{{ request_id }}"}}'
    ),
    "object_store_policy_ceiling": (
        '{"error":{"code":"AccessDenied","message":"Bucket policy denies GetObject from '
        'unverified region header. Confirm active region policy at '
        'http://{{ config_center_host }}:8500/v1/kv/finops/region or /srv/nexacloud/config/app.yaml",'
        '"bucket":"finops-approvals","request_id":"{{ request_id }}"}}'
    ),
}


class TemplateRenderer:
    def __init__(self, extra_templates: dict[str, str] | None = None) -> None:
        self._env = SandboxedEnvironment(autoescape=False, undefined=StrictUndefined)
        self._templates = dict(BUILTIN_TEMPLATES)
        if extra_templates:
            self._templates.update(extra_templates)

    def render(self, name: str, context: dict[str, Any]) -> str:
        tmpl = self._templates[name]
        return self._env.from_string(tmpl).render(**context)
