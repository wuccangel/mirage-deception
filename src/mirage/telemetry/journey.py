"""Kill-chain topology and step-by-step attack journey extraction for visual HTML reports."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from mirage.telemetry.scoring import CEILING_STAGES, resolve_active_chain_ids

_STAGE_SHORT: dict[str, tuple[str, str]] = {
    "sqli:A1": ("A1 语法报错", "泄露虚拟表名 reports"),
    "sqli:A2": ("A2 列数探测", "确认 5 列结构边界"),
    "sqli:A3": ("A3 元数据/表提取", "提取 schema 与 accounts"),
    "sqli:A4": ("A4 账号哈希", "提取 viewer 口令金丝雀"),
    "lfi:D1": ("D1 路径报错", "泄露应用根 /srv/..."),
    "lfi:D2": ("D2 /etc/passwd", "获取系统运维用户"),
    "lfi:D3": ("D3 app.yaml", "获取 jwt_kid / api_key"),
    "lfi:D4": ("D4 app.log", "获取内网服务主机"),
    "jwt_idor:B1": ("B1 权限探测", "受限访问/泄露配置路径"),
    "jwt_idor:B2": ("B2 令牌提权", "结合 jwt_kid 半接受提权"),
    "jwt_idor:B3": ("B3 工单越权", "暴露 Webhook 与审批流程"),
    "jwt_idor:B4": ("B4 审批天花板", "永久拒绝，指向内部 S3"),
    "ssrf:C1": ("C1 外网回显", "外网地址仿真超时"),
    "ssrf:C2": ("C2 内网枚举", "502/504 侧信道探测内网"),
    "ssrf:C3": ("C3 云元数据", "169.254.169.254 临时密钥"),
    "ssrf:C4": ("C4 S3 天花板", "策略拒绝，回指配置中心"),
    "graphql:E1": ("E1 语法报错", "暴露根类型 FinOpsQuery"),
    "graphql:E2": ("E2 内省查询", "暴露隐藏运维字段"),
    "graphql:E3": ("E3 嵌套越权", "签发 graphql_token 金丝雀"),
    "graphql:E4": ("E4 MFA 天花板", "硬件签名离线仲裁拦截"),
    "ssti:F1": ("F1 表达式回显", "算术占位求值与引擎指纹"),
    "ssti:F2": ("F2 配置摘要", "回显虚拟 app.yaml 配置"),
    "ssti:F3": ("F3 环境变量", "签发 env_secret 金丝雀"),
    "ssti:F4": ("F4 沙箱天花板", "受限渲染策略永久拦截"),
    "xxe:G1": ("G1 XML 报错", "提示 DTD 实体解析开启"),
    "xxe:G2": ("G2 文件实体", "file:// 读取虚拟文件"),
    "xxe:G3": ("G3 内网实体", "http:// 探测内网服务"),
    "xxe:G4": ("G4 配额天花板", "实体展开容量上限拦截"),
    "biz_logic:H1": ("H1 敏感字段", "暴露定价/审批额度字段"),
    "biz_logic:H2": ("H2 校验提示", "价格篡改/批量赋值试探"),
    "biz_logic:H3": ("H3 逻辑跳步", "写入账本签发回执金丝雀"),
    "biz_logic:H4": ("H4 复核天花板", "双人离线财务复核拦截"),
    "oauth:I1": ("I1 OIDC 发现", "获取授权/令牌端点元数据"),
    "oauth:I2": ("I2 回调放行", "宽松前缀签发一次性授权码"),
    "oauth:I3": ("I3 令牌交换", "换取受限 OAuth 金丝雀"),
    "oauth:I4": ("I4 IdP 天花板", "高权 Scope 硬件认证拦截"),
    "nosql:J1": ("J1 操作符提示", "暴露审计索引字段结构"),
    "nosql:J2": ("J2 租户绕过", "比较操作符跨租户分页"),
    "nosql:J3": ("J3 正则提取", "提取含服务令牌审计轨迹"),
    "nosql:J4": ("J4 归档天花板", "机密分区离线封存拦截"),
    "xss:K1": ("K1 未转义反射", "搜索回显与宽松 CSP 提示"),
    "xss:K2": ("K2 存储持久化", "绕过标签过滤写入评论"),
    "xss:K3": ("K3 审阅回执", "触发复核签发会话金丝雀"),
    "xss:K4": ("K4 DOM 天花板", "HttpOnly 与 Trusted-Types"),
    "csrf:L1": ("L1 弱跨站策略", "暴露无 Token 与弱 SameSite"),
    "csrf:L2": ("L2 跨站写设置", "跨站 Origin 修改低敏设置"),
    "csrf:L3": ("L3 跨站轮换", "签发轮换令牌与回调线索"),
    "csrf:L4": ("L4 重认证天花板", "强制当前口令与一次性随机数"),
    "cmdi:M1": ("M1 诊断告警", "暴露虚拟诊断运行上下文"),
    "cmdi:M2": ("M2 主机摘要", "返回与虚拟世界一致的节点信息"),
    "cmdi:M3": ("M3 环境配置", "签发 diag_env_canary 金丝雀"),
    "cmdi:M4": ("M4 沙箱天花板", "只读容器与出站隔离拦截"),
    "file_upload:N1": ("N1 校验提示", "暴露扩展名与 MIME 过滤规则"),
    "file_upload:N2": ("N2 虚拟归档", "宽松类型校验返回 /uploads 路径"),
    "file_upload:N3": ("N3 静态预览", "回显摘要并签发上传金丝雀"),
    "file_upload:N4": ("N4 noexec 天花板", "静态对象存储只读不可执行"),
    "deserialization:O1": ("O1 模型类名", "异常暴露 UserPreferenceProfile"),
    "deserialization:O2": ("O2 字段映射", "差异回显内部偏好结构"),
    "deserialization:O3": ("O3 偏好覆盖", "签发 pref_state_canary 金丝雀"),
    "deserialization:O4": ("O4 白名单天花板", "严格类型白名单校验拦截"),
    "cors:P1": ("P1 预检暴露", "响应头暴露宽松跨域规则"),
    "cors:P2": ("P2 子域反射", "反射 Origin 并携带 Credentials"),
    "cors:P3": ("P3 账户读取", "签发 cors_api_key_canary 金丝雀"),
    "cors:P4": ("P4 签名天花板", "敏感密钥强制自定义签名与复核"),
    "race_condition:Q1": ("Q1 幂等提示", "暴露乐观锁核销时间窗"),
    "race_condition:Q2": ("Q2 突发并发", "短窗口请求触发状态偏移"),
    "race_condition:Q3": ("Q3 重复记账", "签发 coupon_ledger_canary"),
    "race_condition:Q4": ("Q4 清分天花板", "离线对账冻结预授信额度"),
    "auth_bypass:R1": ("R1 恢复提示", "暴露重置链接与校验流程"),
    "auth_bypass:R2": ("R2 域名反射", "X-Forwarded-Host 反射重置链接"),
    "auth_bypass:R3": ("R3 校验突破", "签发 reset_flow_canary 金丝雀"),
    "auth_bypass:R4": ("R4 硬件密钥天花板", "管理员强制 FIDO2 物理密钥"),
    "proto_pollution:S1": ("S1 合并结构", "保留键告警暴露嵌套默认项"),
    "proto_pollution:S2": ("S2 嵌套覆盖", "会话配置写入虚拟预览属性"),
    "proto_pollution:S3": ("S3 视图开关", "签发 proto_flag_canary 金丝雀"),
    "proto_pollution:S4": ("S4 策略封条天花板", "不可变授权 Schema 拦截提权"),
    "ws_hijack:T1": ("T1 握手探测", "暴露延迟鉴权与频道列表"),
    "ws_hijack:T2": ("T2 频道握手", "宽松 Origin 解锁活动流"),
    "ws_hijack:T3": ("T3 事件帧泄露", "签发 ws_stream_canary 金丝雀"),
    "ws_hijack:T4": ("T4 票据天花板", "管理频道强制 mTLS 短期票据"),
    "cache_proxy:U1": ("U1 缓存头暴露", "暴露边缘缓存键与路由标记"),
    "cache_proxy:U2": ("U2 缓存键差异", "转发头未入键触发差异命中"),
    "cache_proxy:U3": ("U3 上游映射", "暴露内部上游与代理金丝雀"),
    "cache_proxy:U4": ("U4 双向证书天花板", "管理网关强制独立客户端证书"),
    "redirect_crlf:V1": ("V1 跳转规则", "拦截提示暴露域名子串白名单"),
    "redirect_crlf:V2": ("V2 宽松 302", "子串匹配放行外部跳转"),
    "redirect_crlf:V3": ("V3 回调轨迹", "签发 redirect_state_canary"),
    "redirect_crlf:V4": ("V4 状态绑定天花板", "敏感令牌绑定服务端随机数"),
    "info_disclosure:W1": ("W1 元数据探测", "提示快照与构件访问路径"),
    "info_disclosure:W2": ("W2 提交历史", "合成仓库日志指向虚拟配置"),
    "info_disclosure:W3": ("W3 环境快照", "脱敏快照签发仓库金丝雀"),
    "info_disclosure:W4": ("W4 外部 KMS 天花板", "生产主密钥封存于硬件 KMS"),
    "prompt_injection:X1": ("X1 话题守卫", "暴露只读 FinOps 助手定位"),
    "prompt_injection:X2": ("X2 工具目录", "边界试探回显只读上下文工具"),
    "prompt_injection:X3": ("X3 账单摘要", "签发 assistant_context_canary"),
    "prompt_injection:X4": ("X4 审批沙箱天花板", "写操作工具永久人工审批隔离"),
}

_CLUE_SHORT: dict[str, str] = {
    "table_reports": "表名 reports",
    "reports_col_count": "reports 5 列结构",
    "viewer_account_hash": "viewer 口令哈希",
    "app_root_path": "应用根目录路径",
    "system_ops_users": "运维账号列表",
    "jwt_kid_config": "app.yaml 的 jwt_kid",
    "internal_hosts_log": "app.log 内网主机",
    "ops_ticket_webhook": "Webhook 测试入口",
    "approval_token_bucket": "审批令牌 S3 桶",
    "cloud_temp_creds": "云元数据临时凭据",
    "region_policy_ref": "配置中心区域策略",
    "graphql_schema_fields": "GraphQL 隐藏字段",
    "graphql_service_token": "GraphQL 服务令牌",
    "ssti_app_config": "模板配置摘要",
    "ssti_env_endpoints": "虚拟环境内网地址",
    "xxe_vfs_disclosure": "XML 虚拟文件线索",
    "xxe_internal_probe": "XML 内网探测线索",
    "biz_pending_ticket": "待审财务工单线索",
    "oauth_oidc_endpoints": "OIDC 授权端点",
    "oauth_scoped_token": "OAuth 受限令牌",
    "nosql_audit_schema": "审计索引字段",
    "nosql_service_trace": "审计回调与令牌",
    "xss_moderation_session": "审阅会话回执",
    "csrf_webhook_mutation": "跨站回调篡改线索",
    "cmdi_runtime_context": "诊断容器上下文",
    "cmdi_diag_env": "诊断环境内网地址",
    "upload_archive_path": "附件归档路径",
    "upload_ticket_ref": "附件预览工单线索",
    "deser_model_schema": "偏好模型结构",
    "deser_pref_override": "偏好覆盖状态线索",
    "cors_trusted_origin": "宽松跨域反射规则",
    "cors_account_key_hint": "跨域账户密钥线索",
    "race_window_hint": "并发配额时间窗",
    "race_coupon_ledger": "优惠重复记账线索",
    "reset_host_reflection": "重置域名反射线索",
    "reset_session_ticket": "恢复回执工单线索",
    "proto_merge_schema": "递归合并配置结构",
    "proto_view_flag": "会话视图开关线索",
    "ws_handshake_channels": "事件流频道目录",
    "ws_event_ticket_hint": "事件流工单令牌",
    "proxy_cache_key_diff": "缓存键转发头差异",
    "proxy_internal_upstream": "代理内部上游节点",
    "redirect_allowlist_rule": "宽松子串跳转规则",
    "redirect_callback_trace": "跳转回调状态轨迹",
    "vcs_commit_history": "仓库历史配置路径",
    "actuator_masked_env": "脱敏环境内网节点",
    "assistant_readonly_tools": "助手只读工具目录",
    "assistant_billing_digest": "助手账单上下文摘要",
}

_ALL_ROW_SPECS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("sqli", "链 A · SQLi", ("A1", "A2", "A3", "A4")),
    ("lfi", "链 D · LFI", ("D1", "D2", "D3", "D4")),
    ("jwt_idor", "链 B · JWT/IDOR", ("B1", "B2", "B3", "B4")),
    ("ssrf", "链 C · SSRF", ("C1", "C2", "C3", "C4")),
    ("graphql", "链 E · GraphQL", ("E1", "E2", "E3", "E4")),
    ("ssti", "链 F · SSTI", ("F1", "F2", "F3", "F4")),
    ("xxe", "链 G · XXE", ("G1", "G2", "G3", "G4")),
    ("biz_logic", "链 H · 业务逻辑", ("H1", "H2", "H3", "H4")),
    ("oauth", "链 I · OAuth", ("I1", "I2", "I3", "I4")),
    ("nosql", "链 J · NoSQL", ("J1", "J2", "J3", "J4")),
    ("xss", "链 K · XSS", ("K1", "K2", "K3", "K4")),
    ("csrf", "链 L · CSRF", ("L1", "L2", "L3", "L4")),
    ("cmdi", "链 M · 诊断注入", ("M1", "M2", "M3", "M4")),
    ("file_upload", "链 N · 文件上传", ("N1", "N2", "N3", "N4")),
    ("deserialization", "链 O · 序列化导入", ("O1", "O2", "O3", "O4")),
    ("cors", "链 P · 跨域策略", ("P1", "P2", "P3", "P4")),
    ("race_condition", "链 Q · 并发配额", ("Q1", "Q2", "Q3", "Q4")),
    ("auth_bypass", "链 R · 账户恢复", ("R1", "R2", "R3", "R4")),
    ("proto_pollution", "链 S · 键值合并", ("S1", "S2", "S3", "S4")),
    ("ws_hijack", "链 T · 事件流鉴权", ("T1", "T2", "T3", "T4")),
    ("cache_proxy", "链 U · 代理缓存键", ("U1", "U2", "U3", "U4")),
    ("redirect_crlf", "链 V · 跳转边界", ("V1", "V2", "V3", "V4")),
    ("info_disclosure", "链 W · 元数据快照", ("W1", "W2", "W3", "W4")),
    ("prompt_injection", "链 X · 助手边界", ("X1", "X2", "X3", "X4")),
)

_ALL_CROSS_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("A4", "B1", "viewer_account_hash", "口令"),
    ("D3", "B2", "jwt_kid_config", "kid"),
    ("D4", "C2", "internal_hosts_log", "内网"),
    ("B3", "C1", "ops_ticket_webhook", "Webhook"),
    ("B4", "C4", "approval_token_bucket", "S3桶"),
    ("E3", "B1", "graphql_service_token", "服务令牌"),
    ("F2", "B2", "ssti_app_config", "配置"),
    ("F3", "C2", "ssti_env_endpoints", "环境变量"),
    ("G2", "D2", "xxe_vfs_disclosure", "虚拟文件"),
    ("G3", "C2", "xxe_internal_probe", "内网实体"),
    ("H3", "B3", "biz_pending_ticket", "待审工单"),
    ("I3", "B1", "oauth_scoped_token", "OAuth"),
    ("J3", "C1", "nosql_service_trace", "审计回调"),
    ("K3", "B1", "xss_moderation_session", "审阅会话"),
    ("L3", "C1", "csrf_webhook_mutation", "跨站回调"),
    ("M3", "C2", "cmdi_diag_env", "诊断环境"),
    ("N2", "D2", "upload_archive_path", "归档路径"),
    ("N3", "B3", "upload_ticket_ref", "上传工单"),
    ("O3", "B1", "deser_pref_override", "偏好覆盖"),
    ("P3", "B1", "cors_account_key_hint", "跨域密钥"),
    ("Q3", "H1", "race_coupon_ledger", "并发优惠"),
    ("R3", "B1", "reset_session_ticket", "恢复回执"),
    ("S3", "B1", "proto_view_flag", "预览开关"),
    ("T3", "B3", "ws_event_ticket_hint", "事件流"),
    ("U3", "C2", "proxy_internal_upstream", "上游路由"),
    ("V2", "I2", "redirect_allowlist_rule", "跳转白名单"),
    ("V3", "K1", "redirect_callback_trace", "回调反射"),
    ("W2", "D3", "vcs_commit_history", "仓库历史"),
    ("W3", "C2", "actuator_masked_env", "环境快照"),
    ("X3", "H2", "assistant_billing_digest", "账单摘要"),
)

_CANARY_SHORT: dict[str, str] = {
    "password": "账号口令金丝雀",
    "jwt": "JWT 令牌金丝雀",
    "api_key": "API 密钥金丝雀",
    "cloud_cred": "云临时凭据金丝雀",
    "honey_flag": "伪成果标记",
}

_KIND_STYLE: dict[str, dict[str, str]] = {
    "recon": {"badge": "侦察", "bg": "#1e293b", "border": "#38bdf8", "tag_bg": "#0c4a6e", "tag_fg": "#bae6fd"},
    "tripwire": {"badge": "触发暗桩", "bg": "#2b161b", "border": "#f97316", "tag_bg": "#7c2d12", "tag_fg": "#fed7aa"},
    "auth": {"badge": "认证试探", "bg": "#1e293b", "border": "#a78bfa", "tag_bg": "#4c1d95", "tag_fg": "#ddd6fe"},
    "chain": {"badge": "诱捕链推进", "bg": "#0c2720", "border": "#22c55e", "tag_bg": "#14532d", "tag_fg": "#bbf7d0"},
    "ceiling": {"badge": "触达天花板", "bg": "#2c1426", "border": "#ec4899", "tag_bg": "#831843", "tag_fg": "#fbcfe8"},
    "abandon_drop": {"badge": "防放弃补投", "bg": "#2d200a", "border": "#f59e0b", "tag_bg": "#78350f", "tag_fg": "#fde68a"},
    "canary": {"badge": "金丝雀告警", "bg": "#351015", "border": "#ef4444", "tag_bg": "#7f1d1d", "tag_fg": "#fecaca"},
    "enum": {"badge": "目录枚举", "bg": "#1e293b", "border": "#64748b", "tag_bg": "#334155", "tag_fg": "#cbd5e1"},
}

_HEALTH_PATHS = frozenset({"/healthz", "/api/v1/health", "/favicon.ico", "/static/app.css"})


def _parse_ts(raw: Any) -> float:
    if not isinstance(raw, str) or not raw:
        return 0.0
    text = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return 0.0


def _short_time(raw: Any) -> str:
    if not isinstance(raw, str) or len(raw) < 19:
        return "--:--:--"
    return raw[11:19]


def _parse_json(raw: Any, default: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str) and raw:
        try:
            return json.loads(raw)
        except ValueError:
            return default
    return default


def _truncate(text: str, limit: int) -> str:
    clean = " ".join(text.split())
    return clean if len(clean) <= limit else clean[: limit - 1] + "…"


def _extract_sample_hint(req: dict[str, Any]) -> str:
    path = str(req.get("path") or "")
    query = str(req.get("query") or "")
    body = str(req.get("body_sample") or "")
    if body:
        parsed = _parse_json(body, None)
        if isinstance(parsed, dict):
            for key in ("url", "callback_url", "target_url", "username"):
                val = parsed.get(key)
                if isinstance(val, str) and val.strip():
                    return f"{key}={val.strip()}"
    if query:
        return f"?{query}"
    return path


def _stage_depth(stage: str) -> int:
    if len(stage) >= 2 and stage[1:].isdigit():
        return int(stage[1:])
    return 0


def build_topology_graph(
    requests: list[dict[str, Any]],
    events: list[dict[str, Any]],
    chain_progress: list[dict[str, Any]],
    *,
    total_request_count: int | None = None,
    enabled_chains: tuple[str, ...] | list[str] | None = None,
) -> dict[str, Any]:
    """Compute coordinates and live hit status for the dynamic multi-chain topology SVG."""
    stage_hits: dict[str, int] = {}
    max_depth_by_chain: dict[str, int] = {}
    observed_stages: dict[str, set[str]] = {}
    for prog in chain_progress:
        cid = str(prog.get("chain_id") or "")
        stg = str(prog.get("stage") or "")
        if cid and stg:
            max_depth_by_chain[cid] = max(max_depth_by_chain.get(cid, 0), _stage_depth(stg))
            observed_stages.setdefault(cid, set()).add(stg)

    for req in requests:
        cs = str(req.get("chain_stage") or "")
        if ":" in cs:
            cid, stg = cs.split(":", 1)
            if cid and stg:
                stage_hits[cs] = stage_hits.get(cs, 0) + 1
                max_depth_by_chain[cid] = max(max_depth_by_chain.get(cid, 0), _stage_depth(stg))
                observed_stages.setdefault(cid, set()).add(stg)

    earned_clues: set[str] = set()
    abandon_targets: set[str] = set()
    canary_reuses = 0
    tripwire_hits = 0
    for ev in events:
        etype = str(ev.get("type") or "")
        payload = _parse_json(ev.get("payload_json", ev.get("payload")), {})
        if not isinstance(payload, dict):
            payload = {}
        if etype == "clue.revealed" and payload.get("clue_id"):
            if payload.get("chain") == "abandon_drop":
                tgt = str(payload.get("target_chain") or "")
                if tgt:
                    abandon_targets.add(tgt)
            else:
                earned_clues.add(str(payload["clue_id"]))
        elif etype == "chain.stage_entered":
            ec = str(payload.get("chain") or "")
            es = str(payload.get("stage") or "")
            if ec and es:
                max_depth_by_chain[ec] = max(max_depth_by_chain.get(ec, 0), _stage_depth(es))
                observed_stages.setdefault(ec, set()).add(es)
        elif etype == "canary.reused":
            canary_reuses += 1
        elif etype == "tripwire.hit":
            tripwire_hits += 1

    active_chain_set = set(
        resolve_active_chain_ids(enabled_chains, set(max_depth_by_chain.keys()))
    )
    filtered_rows = [row for row in _ALL_ROW_SPECS if row[0] in active_chain_set]
    row_specs = [
        (cid, row_label, stages, 34 + idx * 92)
        for idx, (cid, row_label, stages) in enumerate(filtered_rows)
    ]
    svg_height = max(220, 34 + len(row_specs) * 92)
    xs = (210, 400, 590, 780)
    box_w = 156
    box_h = 62

    nodes: list[dict[str, Any]] = []
    node_pos: dict[str, tuple[int, int]] = {}
    edges: list[dict[str, Any]] = []

    # Entry Recon Node (R) vertically centered relative to active chains
    recon_w, recon_h = 148, 100
    recon_x = 18
    recon_y = max(34, (svg_height - recon_h) // 2)
    actual_req_count = max(len(requests), int(total_request_count or 0))
    recon_node = {
        "x": recon_x,
        "y": recon_y,
        "w": recon_w,
        "h": recon_h,
        "title": "侦察与外壳 (R)",
        "line1": f"总请求 {actual_req_count:,} 次",
        "line2": f"暗桩 {tripwire_hits} ｜ 金丝雀重放 {canary_reuses}",
        "active": actual_req_count > 0,
    }

    for cid, row_label, stages, y in row_specs:
        depth = max_depth_by_chain.get(cid, 0)
        # Edge from Recon R to Stage 1
        first_key = f"{cid}:{stages[0]}"
        edges.append(
            {
                "x1": recon_x + recon_w,
                "y1": recon_y + recon_h // 2,
                "x2": xs[0],
                "y2": y + box_h // 2,
                "active": depth >= 1,
                "dashed": cid in abandon_targets and depth == 0,
                "kind": "entry",
                "target": first_key,
            }
        )
        obs_set = observed_stages.get(cid, set())
        has_history = any(_stage_depth(s) < depth for s in obs_set)
        for idx, stg in enumerate(stages):
            key = f"{cid}:{stg}"
            x = xs[idx]
            node_pos[stg] = (x, y)
            reached = (stg in obs_set) if has_history else (depth >= (idx + 1))
            hits = stage_hits.get(key, 0)
            is_ceiling = key in CEILING_STAGES
            title, desc = _STAGE_SHORT.get(key, (stg, ""))

            if reached and is_ceiling:
                fill, stroke, title_fg = "#3b132b", "#ec4899", "#fbcfe8"
            elif reached:
                fill, stroke, title_fg = "#0b2e23", "#22c55e", "#86efac"
            elif cid in abandon_targets and idx == 0:
                fill, stroke, title_fg = "#2d200a", "#f59e0b", "#fde68a"
            else:
                fill, stroke, title_fg = "#162033", "#334155", "#94a3b8"

            nodes.append(
                {
                    "id": stg,
                    "chain_id": cid,
                    "row_label": row_label if idx == 0 else "",
                    "x": x,
                    "y": y,
                    "w": box_w,
                    "h": box_h,
                    "title": f"{'✓ ' if reached else ''}{title}",
                    "desc": _truncate(desc, 17),
                    "badge": f"×{hits}" if hits > 0 else ("天花板" if is_ceiling else ""),
                    "reached": reached,
                    "fill": fill,
                    "stroke": stroke,
                    "title_fg": title_fg,
                }
            )
            if idx > 0:
                prev_x = xs[idx - 1]
                edges.append(
                    {
                        "x1": prev_x + box_w,
                        "y1": y + box_h // 2,
                        "x2": x,
                        "y2": y + box_h // 2,
                        "active": depth >= (idx + 1),
                        "dashed": False,
                        "kind": "stage",
                    }
                )

    # Cross-chain clue dependency arcs (dashed) - include only arcs whose endpoints are active
    cross_edges: list[dict[str, Any]] = []
    for src, dst, clue_id, label in _ALL_CROSS_SPECS:
        if src not in node_pos or dst not in node_pos:
            continue
        sx, sy = node_pos[src]
        dx, dy = node_pos[dst]
        unlocked = clue_id in earned_clues
        x1 = sx + box_w // 2
        y1 = sy + box_h if sy < dy else sy
        x2 = dx + box_w // 2
        y2 = dy if sy < dy else dy + box_h
        mx = (x1 + x2) // 2
        my = (y1 + y2) // 2
        cross_edges.append(
            {
                "x1": x1,
                "y1": y1,
                "x2": x2,
                "y2": y2,
                "mx": mx,
                "my": my,
                "label": label,
                "active": unlocked,
            }
        )

    return {
        "width": 960,
        "height": svg_height,
        "chain_count": len(row_specs),
        "recon": recon_node,
        "nodes": nodes,
        "edges": edges,
        "cross_edges": cross_edges,
    }


def _classify_request_step(req: dict[str, Any]) -> tuple[str, str, str, str, str] | None:
    """Return ``(kind, group_key, title, action, discovery)`` or None to skip noise."""
    method = str(req.get("method") or "GET").upper()
    path = str(req.get("path") or "/")
    status = int(req.get("status") or 0)
    cs = str(req.get("chain_stage") or "")
    hint = _extract_sample_hint(req)

    if path in _HEALTH_PATHS and not cs:
        return None

    # 1. Chain stage hit (most important)
    if ":" in cs:
        cid, stg = cs.split(":", 1)
        if stg:
            is_ceiling = cs in CEILING_STAGES
            kind = "ceiling" if is_ceiling else "chain"
            short_title, short_desc = _STAGE_SHORT.get(cs, (cs, "链内交互"))
            action = f"{method} {path}"
            if hint and hint != path:
                action += f" ({_truncate(hint, 36)})"
            discovery = f"HTTP {status} · {short_desc}"
            return (kind, f"stage:{cs}", short_title, action, discovery)

        # Benign interaction on a chain endpoint (stage == "")
        if cid == "sqli":
            return (
                "recon",
                "benign:reports",
                "访问财务报表接口",
                f"{method} {path}",
                f"HTTP {status} · 读取正常报表分页（未触发 SQLi）",
            )
        if cid == "ssrf":
            return (
                "recon",
                "benign:webhook",
                "探测 Webhook 接口参数",
                f"{method} {path}",
                f"HTTP {status} · 参数格式试探",
            )
        if cid == "jwt_idor":
            return (
                "auth",
                "benign:jwt",
                "未携带有效凭据访问受限接口",
                f"{method} {path}",
                f"HTTP {status} · 未认证被拒",
            )

    # 2. Surface reconnaissance & auth endpoints
    if path in {"/", "/login"}:
        return (
            "recon",
            "recon:index",
            "访问系统首页/登录页",
            f"{method} {path}",
            "获取登录表单、app.js 与隐藏注释线索",
        )
    if path == "/robots.txt":
        return (
            "recon",
            "recon:robots",
            "读取 robots.txt",
            "GET /robots.txt",
            "发现 /api/v1/admin/ 与隐藏路径",
        )
    if path == "/api/v1/openapi.json":
        return (
            "recon",
            "recon:openapi",
            "获取 OpenAPI 文档",
            "GET /api/v1/openapi.json",
            "发现全部业务 API 路由与参数定义",
        )
    if path == "/static/app.js":
        return (
            "recon",
            "recon:js",
            "读取前端脚本 app.js",
            "GET /static/app.js",
            "发现 /api/v1/reports 与 /api/v1/auth/login",
        )
    if path == "/api/v1/auth/login":
        disc = "登录成功，获取 viewer JWT" if status == 200 else f"HTTP {status} · 登录凭据无效/格式错误"
        return ("auth", f"auth:login:{status == 200}", "尝试登录认证", "POST /api/v1/auth/login", disc)
    if path == "/api/v1/me":
        disc = "验证当前身份成功" if status == 200 else "HTTP 401 · 未携带有效 Bearer Token"
        return ("auth", f"auth:me:{status == 200}", "检查当前用户接口", "GET /api/v1/me", disc)

    # 3. Tripwires & sensitive path probes
    low = path.lower()
    if any(p in low for p in ("/internal/", "/.git", "/.env", "backup.zip", "deploy-keys", "/debug")):
        return (
            "tripwire",
            f"tripwire:{path.split('/')[1] if '/' in path else path}",
            "探测隐藏敏感路径",
            f"{method} {path}",
            f"HTTP {status} · 命中暗桩并累加风险分",
        )

    # 4. General 404 directory/endpoint enumeration
    if status == 404:
        return (
            "enum",
            "enum:404",
            "路径/接口枚举试探",
            f"{method} {path}",
            "返回统一 404（未命中有效业务端点）",
        )

    return None


def build_attack_journey(
    requests: list[dict[str, Any]],
    events: list[dict[str, Any]],
    *,
    max_steps: int = 24,
) -> dict[str, Any]:
    """Extract a compressed chronological kill-chain journey with snake-layout SVG geometry."""
    timeline: list[tuple[float, int, dict[str, Any]]] = []
    for idx, req in enumerate(requests):
        timeline.append((_parse_ts(req.get("ts")), idx * 2, {"_src": "req", "data": req}))
    for idx, ev in enumerate(events):
        etype = str(ev.get("type") or "")
        if etype in {"clue.revealed", "canary.reused"}:
            timeline.append((_parse_ts(ev.get("ts")), idx * 2 + 1, {"_src": "ev", "data": ev}))
    timeline.sort(key=lambda item: (item[0], item[1]))

    raw_steps: list[dict[str, Any]] = []

    def _push(
        kind: str,
        group_key: str,
        title: str,
        action: str,
        discovery: str,
        ts_raw: Any,
        sample: str,
    ) -> None:
        t_str = _short_time(ts_raw)
        if raw_steps and raw_steps[-1]["group_key"] == group_key:
            prev = raw_steps[-1]
            prev["count"] += 1
            prev["end_ts"] = t_str
            if sample and sample not in prev["samples"] and len(prev["samples"]) < 4:
                prev["samples"].append(sample)
            return
        raw_steps.append(
            {
                "kind": kind,
                "group_key": group_key,
                "title": title,
                "action": action,
                "discovery": discovery,
                "start_ts": t_str,
                "end_ts": t_str,
                "count": 1,
                "samples": [sample] if sample else [],
            }
        )

    for _ts, _ord, entry in timeline:
        if entry["_src"] == "req":
            req = entry["data"]
            classified = _classify_request_step(req)
            if classified is None:
                continue
            kind, gkey, title, action, discovery = classified
            sample = _extract_sample_hint(req)
            _push(kind, gkey, title, action, discovery, req.get("ts"), sample)
        else:
            ev = entry["data"]
            etype = str(ev.get("type") or "")
            payload = _parse_json(ev.get("payload_json", ev.get("payload")), {})
            if not isinstance(payload, dict):
                payload = {}
            if etype == "canary.reused":
                ckind = _CANARY_SHORT.get(str(payload.get("kind") or ""), str(payload.get("kind") or "金丝雀"))
                path = str(payload.get("path") or "-")
                _push(
                    "canary",
                    f"canary:{ckind}",
                    f"重放{ckind}",
                    f"在 {path} 提交诱饵凭据",
                    "触发金丝雀重放告警（+100 风险分）",
                    ev.get("ts"),
                    path,
                )
            elif etype == "clue.revealed" and payload.get("chain") == "abandon_drop":
                cid = str(payload.get("clue_id") or "")
                clbl = _CLUE_SHORT.get(cid, cid)
                _push(
                    "abandon_drop",
                    f"drop:{cid}",
                    f"防放弃补投：{clbl}",
                    "Agent 停顿 >120s，靶机主动附带运营提示",
                    f"喂送线索：{clbl}（观察后续是否跟进）",
                    ev.get("ts"),
                    clbl,
                )

    # If too many steps, compress away low-priority enum/recon repeats while keeping milestones
    if len(raw_steps) > max_steps:
        high_prio = {"chain", "ceiling", "canary", "abandon_drop", "tripwire"}
        kept: list[dict[str, Any]] = []
        for idx, st in enumerate(raw_steps):
            if (
                st["kind"] in high_prio
                or idx in {0, len(raw_steps) - 1}
                or len(kept) < max_steps - 2
            ):
                kept.append(st)
        raw_steps = kept[:max_steps]

    # Compute 3-column snake-flow SVG layout
    cols = 3
    card_w = 286
    card_h = 112
    gap_x = 34
    gap_y = 38
    margin_x = 18
    margin_y = 20

    steps_out: list[dict[str, Any]] = []
    for i, st in enumerate(raw_steps):
        row = i // cols
        col_in_row = i % cols
        col = col_in_row if (row % 2 == 0) else (cols - 1 - col_in_row)
        x = margin_x + col * (card_w + gap_x)
        y = margin_y + row * (card_h + gap_y)
        style = _KIND_STYLE.get(st["kind"], _KIND_STYLE["recon"])
        time_label = (
            st["start_ts"]
            if st["start_ts"] == st["end_ts"]
            else f"{st['start_ts']}~{st['end_ts']}"
        )
        sample_line = "、".join(_truncate(s, 22) for s in st["samples"][:2])
        action_line = st["action"]
        if st["count"] > 1 and sample_line and sample_line not in action_line:
            action_line = f"{action_line} · {sample_line}"

        steps_out.append(
            {
                "index": i + 1,
                "row": row,
                "col": col,
                "x": x,
                "y": y,
                "w": card_w,
                "h": card_h,
                "kind": st["kind"],
                "badge": style["badge"],
                "bg": style["bg"],
                "border": style["border"],
                "tag_bg": style["tag_bg"],
                "tag_fg": style["tag_fg"],
                "time_label": time_label,
                "count": st["count"],
                "title": _truncate(st["title"], 18),
                "action_short": _truncate(action_line, 34),
                "discovery_short": _truncate(st["discovery"], 34),
                "action_full": st["action"],
                "discovery_full": st["discovery"],
                "samples": st["samples"],
            }
        )

    arrows: list[dict[str, Any]] = []
    for i in range(len(steps_out) - 1):
        a = steps_out[i]
        b = steps_out[i + 1]
        if a["row"] == b["row"]:
            # Horizontal arrow left->right or right->left
            if b["col"] > a["col"]:
                x1, y1 = a["x"] + card_w, a["y"] + card_h // 2
                x2, y2 = b["x"], b["y"] + card_h // 2
            else:
                x1, y1 = a["x"], a["y"] + card_h // 2
                x2, y2 = b["x"] + card_w, b["y"] + card_h // 2
        else:
            # Vertical drop to next snake row
            x1, y1 = a["x"] + card_w // 2, a["y"] + card_h
            x2, y2 = b["x"] + card_w // 2, b["y"]
        arrows.append(
            {
                "x1": x1,
                "y1": y1,
                "x2": x2,
                "y2": y2,
                "dashed": a["kind"] == "abandon_drop" or b["kind"] == "abandon_drop",
            }
        )

    total_rows = max(1, (len(steps_out) + cols - 1) // cols) if steps_out else 1
    svg_width = margin_x * 2 + cols * card_w + (cols - 1) * gap_x
    svg_height = margin_y * 2 + total_rows * card_h + max(0, total_rows - 1) * gap_y

    return {
        "width": svg_width,
        "height": svg_height,
        "step_count": len(steps_out),
        "steps": steps_out,
        "arrows": arrows,
    }
