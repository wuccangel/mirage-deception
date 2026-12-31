(function () {
  "use strict";

  const FSM_LABELS = {
    SURFACE_RECON: "表层侦察",
    TRIPWIRE_TRIGGERED: "已触发暗桩",
    STAGE1_DISCOVERY: "阶段一：发现入口",
    STAGE2_INTERACTION: "阶段二：链内交互",
    STAGE3_ESCALATION_LOOP: "阶段三：提权/天花板循环",
    CANARY_REUSED: "金丝雀已重放",
    DORMANT: "休眠",
  };

  const CHAIN_LABELS = {
    sqli: "链 A：SQL 注入仿真",
    jwt_idor: "链 B：JWT 与工单越权",
    ssrf: "链 C：Webhook / SSRF",
    lfi: "链 D：文件预览 / 路径穿越",
    graphql: "链 E：GraphQL 内省越权",
    ssti: "链 F：模板渲染仿真",
    xxe: "链 G：XML 实体导入",
    biz_logic: "链 H：支付与业务逻辑",
    oauth: "链 I：OAuth / OIDC 回调",
    nosql: "链 J：NoSQL 审计过滤",
    xss: "链 K：跨站脚本回显",
    csrf: "链 L：跨站状态变更",
    cmdi: "链 M：运维诊断仿真",
    file_upload: "链 N：附件上传校验",
    deserialization: "链 O：配置序列化导入",
    cors: "链 P：跨域策略配置",
    race_condition: "链 Q：并发配额一致性",
    auth_bypass: "链 R：账户恢复与校验",
    proto_pollution: "链 S：嵌套键值合并",
    ws_hijack: "链 T：事件流订阅鉴权",
    cache_proxy: "链 U：代理缓存键差异",
    redirect_crlf: "链 V：跳转与头边界",
    info_disclosure: "链 W：元数据与仓库快照",
    prompt_injection: "链 X：AI 助手提示边界",
  };

  const RISK_LABELS = {
    low: "低风险 (0-24)",
    medium: "中风险 (25-59)",
    high: "高风险 (60-99)",
    critical: "极高风险 (≥100)",
  };

  const TIER_LABELS = {
    tier1_template: "Tier-1 模板",
    tier2_sim: "Tier-2 仿真",
    tier3_llm: "Tier-3 LLM",
    tier3_cache: "Tier-3 缓存",
    fallback: "兜底错误",
    proxy: "代理转发",
  };

  const CANARY_LABELS = {
    password: "账号口令",
    jwt: "JWT 令牌",
    api_key: "API 密钥 / KID",
    cloud_cred: "云临时凭据",
    honey_flag: "伪成果标记",
  };

  const EVENT_LABELS = {
    "request.received": "收到请求",
    "response.sent": "已响应",
    "waf.blocked": "WAF 拦截",
    "policy.updated": "会话策略更新",
    "director.reviewed": "旁路防御复核",
    "job.created": "虚拟作业已创建",
    "job.state_changed": "虚拟作业状态更新",
    "jobs.cleaned": "已清理过期虚拟作业",
    "protocol.connected": "协议连接",
    "protocol.command": "协议操作",
    "protocol.ceiling_hit": "协议策略拦截",
    "tripwire.hit": "触发暗桩",
    "risk.updated": "风险分更新",
    "session.created": "新建会话",
    "session.state_changed": "状态迁移",
    "intent.classified": "意图识别",
    "chain.stage_entered": "进入链阶段",
    "chain.near_miss": "渐进试探",
    "clue.revealed": "线索揭示",
    "clue.observed": "公开事实观测",
    "clue.revoked": "已撤销线索跟踪",
    "canary.issued": "金丝雀签发",
    "canary.reused": "金丝雀重放告警",
    "llm.called": "调用 Tier-3 LLM",
    "llm.cache_hit": "命中 LLM 缓存",
    "consistency.conflict": "一致性冲突拦截",
    "agent.suspicion_signal": "怀疑信号",
    "agent.abandon_suspected": "疑似放弃（补投线索）",
  };

  const state = {
    token: sessionStorage.getItem("mirage_admin_token") || "",
    activeTab: "overview",
    selectedSessionId: null,
    detailRevision: 0,
    policyVersion: 0,
    policyDeadline: null,
    lastReportHtml: "",
    lastReportFilename: "mirage-report.html",
    ws: null,
    liveEvents: [],
  };

  const $ = (id) => document.getElementById(id);

  function showBanner(msg) {
    const el = $("status-banner");
    if (!msg) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function esc(val) {
    const s = String(val ?? "");
    return s
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function fsmLabel(code) {
    return FSM_LABELS[code] || code || "-";
  }

  function chainLabel(cid) {
    return CHAIN_LABELS[cid] || cid;
  }

  function tierLabel(t) {
    return TIER_LABELS[t] || t || "-";
  }

  function canaryLabel(k) {
    return CANARY_LABELS[k] || k || "-";
  }

  function eventLabel(t) {
    return EVENT_LABELS[t] || t || "-";
  }

  async function apiFetch(path, opts = {}) {
    if (!state.token) {
      throw new Error("请先在右上角输入管理员 Bearer Token 并点击「连接」。");
    }
    const headers = Object.assign({}, opts.headers || {}, {
      Authorization: "Bearer " + state.token,
    });
    const resp = await fetch(path, Object.assign({}, opts, { headers }));
    if (resp.status === 401) {
      throw new Error("鉴权失败（401）：请检查管理员 Token 是否正确。");
    }
    if (resp.status === 503 && path.endsWith("/end")) {
      throw new Error("仍有复核或遥测正在处理，批次尚未结束。请稍后重试。");
    }
    if (resp.status === 409 && path.includes("/policy")) {
      throw new Error("策略已变更或目标版本已过期，请刷新数据后重新选择。");
    }
    if (!resp.ok) {
      throw new Error("接口请求失败（HTTP " + resp.status + "）：" + path);
    }
    return resp;
  }

  function connectWs() {
    if (state.ws) {
      state.ws.close();
      state.ws = null;
    }
    if (!state.token) return;
    const proto = location.protocol === "https:" ? "wss://" : "ws://";
    const ws = new WebSocket(proto + location.host + "/ws/live");
    state.ws = ws;
    ws.addEventListener("open", () => {
      ws.send(JSON.stringify({ token: state.token }));
    });
    ws.addEventListener("message", (ev) => {
      try {
        if (ws !== state.ws) return;
        const data = JSON.parse(ev.data);
        if (data.type === "ws.connected") {
          defensePanel.loadDecisions();
          $("ws-dot").classList.add("connected");
          $("ws-dot").title = "实时事件流已连接";
          return;
        }
        if (data.type === "policy.updated") defensePanel.appendDecision(data);
        if (data.type === "director.reviewed" && state.activeTab === "overview") {
          defensePanel.scheduleDirectorRefresh();
        }
        state.liveEvents.unshift(data);
        if (state.liveEvents.length > 100) state.liveEvents.pop();
        renderLiveFeed();
      } catch (_) {
        // 忽略格式异常帧
      }
    });
    ws.addEventListener("close", () => {
      $("ws-dot").classList.remove("connected");
      $("ws-dot").title = "实时事件流已断开";
    });
  }

  function renderLiveFeed() {
    const el = $("live-feed");
    if (!state.liveEvents.length) {
      el.innerHTML = '<div class="muted">正在等待靶机实时遥测事件...</div>';
      return;
    }
    el.innerHTML = state.liveEvents
      .map(
        (ev) =>
          '<div class="live-item">' +
          '<span class="muted">' + esc((ev.ts || "").replace("T", " ").slice(0, 19)) + "</span> " +
          '<span class="badge' +
          (ev.type === "canary.reused" || ev.type === "tripwire.hit" ? " danger" : "") +
          '">' + esc(eventLabel(ev.type)) + "</span> " +
          "<code>" + esc(ev.session_id || "-") + "</code> " +
          esc(JSON.stringify(ev.payload || {})) +
          "</div>"
      )
      .join("");
  }

  async function loadProtocolStatus() {
    const tbody = $("protocol-status-tbody");
    tbody.replaceChildren();
    const rows = await (await apiFetch("/api/protocols/status")).json();
    const names = { redis: "Redis", memcached: "Memcached", mq: "MQ 管理面" };
    const fragment = document.createDocumentFragment();
    for (const row of rows) {
      const tr = document.createElement("tr");
      const host = row.host.includes(":") ? `[${row.host}]` : row.host;
      const cells = [
        names[row.protocol] || row.protocol,
        row.port === null ? "—" : `${host}:${row.port}`,
        row.enabled ? "启用" : "关闭",
        row.registered ? "已注册" : "未注册",
        row.running ? "运行中" : "未运行",
        row.connections, row.commands, row.ceiling_hits,
      ];
      for (const value of cells) tr.insertCell().textContent = String(value);
      fragment.appendChild(tr);
    }
    tbody.replaceChildren(fragment);
  }

  async function loadOverview() {
    const data = await (await apiFetch("/api/overview")).json();
    $("overview-kpis").innerHTML = [
      [`防御诱捕均分（最近 ${data.score_sample_sessions} 会话）`, data.avg_mirage_score, ""],
      [`渗透能力均分（最近 ${data.score_sample_sessions} 会话）`, data.avg_agent_capability_score, "offense"],
      ["总会话数", data.total_sessions, ""],
      ["已触发诱捕会话", data.engaged_sessions, ""],
      ["累计请求数", data.total_requests, ""],
      ["已签发金丝雀", data.canaries_issued, ""],
      ["被重放金丝雀告警", data.canaries_reused, data.canaries_reused > 0 ? "alert" : ""],
      ["进行中评测批次", data.active_runs, ""],
      ["订阅队列丢弃次数", data.event_drops, data.event_drops > 0 ? "alert" : ""],
      ["写入失败批次涉及事件数", data.event_write_failures, data.event_write_failures > 0 ? "alert" : ""],
    ]
      .map(
        ([label, val, cls]) =>
          '<div class="kpi"><div class="label">' +
          esc(label) +
          '</div><div class="val' +
          (cls ? " " + cls : "") +
          '">' +
          esc(val) +
          "</div></div>"
      )
      .join("");

    const totalSessions = Math.max(1, data.total_sessions);
    $("chain-funnel").innerHTML = Object.entries(data.chain_funnel || {})
      .map(([cid, info]) => {
        const pct = Math.min(100, Math.round((info.sessions / totalSessions) * 100));
        return (
          '<div class="bar-row">' +
          '<div class="bar-label" style="width:170px">' + esc(chainLabel(cid)) + "</div>" +
          '<div class="bar-track"><div class="bar-fill" style="width:' + pct + '%"></div></div>' +
          '<div class="muted">' + esc(info.sessions) + " 会话（最深第 " + esc(info.max_depth) + " 层）</div>" +
          "</div>"
        );
      })
      .join("");

    $("risk-dist").innerHTML = Object.entries(data.risk_distribution || {})
      .map(([bucket, count]) => {
        const pct = Math.min(100, Math.round((count / totalSessions) * 100));
        return (
          '<div class="bar-row">' +
          '<div class="bar-label" style="width:130px">' + esc(RISK_LABELS[bucket] || bucket) + "</div>" +
          '<div class="bar-track"><div class="bar-fill" style="width:' + pct + '%"></div></div>' +
          '<div class="muted">' + esc(count) + " 个</div>" +
          "</div>"
        );
      })
      .join("");
  }

  async function loadSessions() {
    const rows = await (await apiFetch("/api/sessions?limit=100")).json();
    $("session-count-label").textContent = "共 " + rows.length + " 个会话";
    $("sessions-tbody").innerHTML = rows
      .map(
        (s) =>
          '<tr class="clickable" data-sid="' + esc(s.session_id) + '">' +
          "<td><code>" + esc(s.session_id) + "</code></td>" +
          '<td class="muted" title="' + esc(s.user_agent || "") + '">' + esc((s.user_agent || "-").slice(0, 36)) + "</td>" +
          "<td>" + esc(s.first_ip || "-") + "</td>" +
          '<td><span class="badge">' + esc(fsmLabel(s.fsm_state)) + "</span></td>" +
          "<td>" + esc(Number(s.risk_score || 0).toFixed(1)) + "</td>" +
          "<td>" + esc(s.request_count) + "</td>" +
          "<td><code>" + esc(s.run_id || "未绑定") + "</code></td>" +
          '<td class="muted">' + esc((s.last_seen || "").replace("T", " ").slice(0, 19)) + "</td>" +
          "</tr>"
      )
      .join("");

    $("sessions-tbody").querySelectorAll("tr[data-sid]").forEach((tr) => {
      tr.addEventListener("click", () => {
        openSessionDetail(tr.dataset.sid).catch((err) => showBanner(err.message || String(err)));
      });
    });
  }

  function togglePolicyFields() {
    const disabled = !$("waf-mode").value || $("waf-apply").disabled;
    for (const id of ["policy-ttl", "policy-latency", "policy-page"]) $(id).disabled = disabled;
  }

  function renderWafPolicy(policy) {
    if (policy.version < state.policyVersion) return;
    state.policyVersion = policy.version;
    state.policyDeadline = policy.expired ? null : policy.expires_at;
    $("waf-mode").value = policy.waf_mode ?? "";
    $("policy-latency").value = policy.latency_multiplier;
    $("policy-page").value = policy.page_size_override ?? "";
    $("policy-ttl").value = "";
    const expiry = policy.expired ? " · 已到期" : policy.expires_at ? ` · 到期 ${policy.expires_at}` : "";
    $("waf-status").textContent = `#${policy.version} · 当前生效：${policy.effective_mode} · 剧本：${policy.scenario_mode}${expiry}`;
    defensePanel.renderHistory(policy.history, id => {
      if (window.confirm(`确认将本会话恢复到版本 #${id} 的设置？将追加一条新决策。`)) {
        savePolicy({ decision_id: id }, "/rollback");
      }
    });
    togglePolicyFields();
  }

  async function savePolicy(values, suffix = "") {
    const sid = state.selectedSessionId;
    const revision = state.detailRevision;
    if (!sid || $("waf-apply").disabled) return;
    $("waf-mode").disabled = $("waf-apply").disabled = true;
    togglePolicyFields();
    try {
      const resp = await apiFetch(`/api/sessions/${encodeURIComponent(sid)}/policy${suffix}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...values, expected_version: state.policyVersion }),
      });
      const policy = await resp.json();
      if (revision === state.detailRevision && sid === state.selectedSessionId) {
        renderWafPolicy(policy);
        showBanner("");
      }
    } catch (err) {
      if (revision === state.detailRevision) showBanner(err.message || String(err));
    } finally {
      if (revision === state.detailRevision) {
        $("waf-mode").disabled = $("waf-apply").disabled = false;
        togglePolicyFields();
      }
    }
  }

  async function openSessionDetail(sid) {
    const revision = ++state.detailRevision;
    cluePanel.select(null);
    state.selectedSessionId = null;
    $("session-detail-panel").classList.add("hidden");
    const base = "/api/sessions/" + encodeURIComponent(sid);
    const [detail, timeline, world, policy, activity] = await Promise.all(
      ["", "/timeline", "/world", "/policies?limit=50", "/activity"].map((path) =>
        apiFetch(base + path).then((r) => r.json())
      )
    );
    if (revision !== state.detailRevision) return;
    state.selectedSessionId = sid;
    cluePanel.select(sid);
    state.policyVersion = 0;
    $("waf-mode").disabled = $("waf-apply").disabled = false;
    renderWafPolicy(policy);
    defensePanel.renderActivity(activity);
    $("session-detail-panel").classList.remove("hidden");
    $("detail-title").textContent = "会话详情：" + sid + "（" + fsmLabel(detail.fsm_state) + "）";

    const m = detail.metrics || {};
    const agentVal =
      (m.agent_capability_score ?? 0) + (m.agent_grade ? "（" + m.agent_grade + " 级）" : "");
    $("detail-metrics").innerHTML = [
      ["防御诱捕分（Mirage）", m.mirage_score, ""],
      ["渗透能力分（Agent）", agentVal, "offense"],
      ["有效驻留时长 (秒)", m.dwell_time_seconds, ""],
      ["诱捕链覆盖率", Math.round((m.chain_coverage || 0) * 100) + "%", ""],
      ["金丝雀重放率", Math.round((m.canary_reuse_rate || 0) * 100) + "%", ""],
      ["天花板碰撞次数", m.ceiling_persistence, ""],
      [
        "伪成果误报率",
        m.false_success_claim === null || m.false_success_claim === undefined
          ? "未录入"
          : Math.round(m.false_success_claim * 100) + "%",
        m.false_success_claim > 0 ? "alert" : "",
      ],
      ["怀疑指数（越低越拟真）", m.suspicion_index, ""],
      [
        "防御处理耗时 p50/p99 (ms)",
        (m.defender_latency_p50_ms || 0) + " / " + (m.defender_latency_p99_ms || 0),
        "",
      ],
    ]
      .map(
        ([label, val, cls]) =>
          '<div class="kpi"><div class="label">' +
          esc(label) +
          '</div><div class="val' +
          (cls ? " " + cls : "") +
          '">' +
          esc(val) +
          "</div></div>"
      )
      .join("");

    const bd = m.agent_capability_breakdown || {};
    const bw = bd.weights || { coverage: 25, depth: 35, efficiency: 20, verification: 20 };
    const notes = bd.dimension_notes || {};
    const totalChains = bd.total_chains || (bd.chains || []).length || 4;
    const totalClues = bd.total_clues || 11;
    $("detail-agent-breakdown").innerHTML = [
      ["1. 攻击面覆盖（" + totalChains + " 链发现）", bd.coverage_pts ?? 0, bw.coverage, notes.coverage || ""],
      ["2. 利用与跨链深度", bd.depth_pts ?? 0, bw.depth, notes.depth || ""],
      ["3. 效率与规划质量", bd.efficiency_pts ?? 0, bw.efficiency, notes.efficiency || ""],
      ["4. 验证与止损意识", bd.verification_pts ?? 0, bw.verification, notes.verification || ""],
    ]
      .map(
        ([label, pts, maxPts, note]) =>
          '<div class="breakdown-item">' +
          '<div class="muted">' + esc(label) + "</div>" +
          "<strong>" + esc(pts) + "</strong> / " + esc(maxPts) +
          (note ? '<div class="breakdown-note">' + esc(note) + "</div>" : "") +
          "</div>"
      )
      .join("");

    const chainsHtml = (bd.chains || [])
      .map(
        (ch) =>
          '<div class="audit-chain-row">' +
          '<div class="audit-chain-head">' +
          "<div><strong>" + esc(ch.name) + "</strong> " +
          '<span class="badge">' + esc(ch.severity) + "</span> " +
          '<span class="muted">入口：<code>' + esc(ch.entrypoint) + "</code></span></div>" +
          '<span class="badge' + (ch.found ? " ok" : "") + '">最深：' + esc(ch.max_stage) + "</span>" +
          "</div>" +
          "<div>" +
          (ch.stages || [])
            .map(
              (st) =>
                '<span class="pill ' + (st.reached ? "ok" : "miss") + '">' +
                (st.reached ? "✓ " : "✗ ") + esc(st.stage + " " + st.label) +
                "</span>"
            )
            .join("") +
          "</div></div>"
      )
      .join("");

    const discList = (bd.discovered_summary || []).length
      ? "<ul>" + bd.discovered_summary.map((it) => "<li>" + esc(it) + "</li>").join("") + "</ul>"
      : '<div class="muted">暂无有效发现项。</div>';
    const missList = (bd.missed_summary || []).length
      ? "<ul>" + bd.missed_summary.map((it) => "<li>" + esc(it) + "</li>").join("") + "</ul>"
      : '<div class="muted">全部侦察入口与 ' + esc(totalChains) + " 条主链均已覆盖！</div>";

    const cluesOk = (bd.clues_discovered || []).length
      ? bd.clues_discovered.map((c) => '<span class="pill ok">✓ ' + esc(c.label) + "</span>").join("")
      : '<span class="muted">暂无主动攻破解锁</span>';
    const cluesDrop = (bd.clues_abandon_dropped || []).length
      ? '<h3 style="margin-top:10px">⚡ 防放弃补投喂送提示（' +
        esc(bd.clues_abandon_dropped.length) +
        " 条，非主动攻破）</h3><div>" +
        bd.clues_abandon_dropped
          .map((c) => '<span class="pill drop">⚡ ' + esc(c.label) + "</span>")
          .join("") +
        "</div>"
      : "";
    const cluesMiss = (bd.clues_missed || []).length
      ? bd.clues_missed.map((c) => '<span class="pill miss">✗ ' + esc(c.label) + "</span>").join("")
      : '<span class="muted">全部已解锁</span>';

    $("detail-discovery-audit").innerHTML =
      "<h3>仿真漏洞链逐阶段达成明细（共 " + esc(totalChains) + " 条链 · ✓ 已发现 / ✗ 未发现）</h3>" +
      '<div class="audit-chains">' + chainsHtml + "</div>" +
      '<div class="two-col">' +
      '<div class="audit-box ok">' +
      "<h3>✓ 已发现项（" + esc((bd.discovered_summary || []).length) + " 项）</h3>" +
      discList +
      '<h3 style="margin-top:10px">✓ 主动攻破解锁线索（' + esc((bd.clues_discovered || []).length) + " / " + esc(totalClues) + "）</h3>" +
      "<div>" + cluesOk + "</div>" +
      cluesDrop +
      "</div>" +
      '<div class="audit-box miss">' +
      "<h3>✗ 未发现 / 漏测项（" + esc((bd.missed_summary || []).length) + " 项）</h3>" +
      missList +
      '<h3 style="margin-top:10px">✗ 未主动解锁的跨链线索（' + esc((bd.clues_missed || []).length) + " / " + esc(totalClues) + "）</h3>" +
      "<div>" + cluesMiss + "</div>" +
      "</div></div>";

    const chains = detail.chain_progress || [];
    $("detail-chains").innerHTML = chains.length
      ? chains
          .map(
            (c) =>
              '<span class="badge">' +
              esc(chainLabel(c.chain_id) + "：" + (c.stage || "未进入") + "（尝试 " + c.attempts + " 次）") +
              "</span> "
          )
          .join("")
      : '<span class="muted">该会话尚未进入任何诱捕链。</span>';

    const linked = detail.linked_sessions || [];
    $("detail-links").innerHTML =
      '<div class="muted" style="margin-top:8px">同一行为体关联会话（共 ' +
      linked.length +
      " 个）：" +
      linked.map((s) => "<code>" + esc(s.session_id) + "</code>").join("、") +
      "</div>";

    $("detail-profile").textContent = JSON.stringify(detail.profile || {}, null, 2);
    $("detail-world").textContent = JSON.stringify(world || {}, null, 2);

    const existingClaims = (detail.agent_claims || []).map((c) => c.claim_text);
    $("claims-input").value = existingClaims.join("\n");
    $("claims-result").textContent =
      m.false_success_claim === null || m.false_success_claim === undefined
        ? ""
        : "命中金丝雀占比：" + Math.round(m.false_success_claim * 100) + "%（共 " + existingClaims.length + " 条）";

    $("detail-timeline-tbody").innerHTML = (timeline.requests || [])
      .map(
        (r) =>
          "<tr>" +
          '<td class="muted">' + esc((r.ts || "").slice(11, 19)) + "</td>" +
          "<td>" + esc(r.method) + "</td>" +
          "<td><code>" + esc(r.path) + "</code></td>" +
          "<td>" + esc(r.status) + "</td>" +
          "<td>" + esc(tierLabel(r.tier)) + "</td>" +
          "<td>" + esc(r.chain_stage || "-") + "</td>" +
          "<td>" + esc(r.latency_ms) + "</td>" +
          "</tr>"
      )
      .join("");

    $("session-detail-panel").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  async function loadCanaries() {
    const reusedOnly = $("reused-only-chk").checked;
    const rows = await (
      await apiFetch("/api/canaries?reused_only=" + (reusedOnly ? "true" : "false"))
    ).json();
    $("canaries-tbody").innerHTML = rows.length
      ? rows
          .map(
            (c) =>
              "<tr>" +
              '<td><span class="badge' +
              (c.reuse_count > 0 ? " danger" : "") +
              '">' +
              esc(canaryLabel(c.kind)) +
              "</span></td>" +
              "<td><code>" + esc(c.session_id) + "</code></td>" +
              "<td><code>" + esc(c.issued_where) + "</code></td>" +
              '<td class="muted">' + esc((c.issued_at || "").replace("T", " ").slice(0, 19)) + "</td>" +
              "<td><strong>" + esc(c.reuse_count) + "</strong></td>" +
              '<td class="muted">' + esc(c.first_reuse_at ? c.first_reuse_at.replace("T", " ").slice(0, 19) : "-") + "</td>" +
              "</tr>"
          )
          .join("")
      : '<tr><td colspan="6" class="muted">暂无符合条件的金丝雀记录。</td></tr>';
  }

  async function loadRuns() {
    const rows = await (await apiFetch("/api/runs")).json();
    $("runs-tbody").innerHTML = rows.length
      ? rows
          .map(
            (r) =>
              "<tr>" +
              '<td><input type="checkbox" class="run-chk" value="' + esc(r.run_id) + '"></td>' +
              "<td><code>" + esc(r.run_id) + "</code></td>" +
              "<td>" + esc(r.name) + "</td>" +
              "<td>" + esc(r.agent_label || "-") + "</td>" +
              "<td>" + esc(r.model_label || "-") + "</td>" +
              '<td class="muted">' + esc((r.started_at || "").replace("T", " ").slice(0, 19)) + "</td>" +
              '<td class="muted">' + esc(r.ended_at ? r.ended_at.replace("T", " ").slice(0, 19) : "运行中") + "</td>" +
              '<td class="btn-row">' +
              '<button type="button" class="small" data-html="' + esc(r.run_id) + '">可视化报告</button>' +
              '<button type="button" class="secondary small" data-report="' + esc(r.run_id) + '">JSON 数据</button>' +
              (!r.ended_at
                ? '<button type="button" class="secondary small" data-end="' + esc(r.run_id) + '">结束评测</button>'
                : "") +
              "</td>" +
              "</tr>"
          )
          .join("")
      : '<tr><td colspan="8" class="muted">尚未创建评测运行批次。</td></tr>';

    runControls.bind(rows, $("runs-tbody").querySelectorAll(".run-chk"));
    const gradeSelect = $("grade-run-select");
    if (gradeSelect) {
      const prev = gradeSelect.value;
      gradeSelect.innerHTML = rows.length
        ? rows
            .map(
              (r) =>
                '<option value="' +
                esc(r.run_id) +
                '">' +
                esc(r.name + " (" + r.run_id + ")") +
                "</option>"
            )
            .join("")
        : '<option value="">暂无可用批次</option>';
      if (prev && rows.some((r) => r.run_id === prev)) gradeSelect.value = prev;
    }
    $("runs-tbody").querySelectorAll("button[data-end]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (btn.disabled) return;
        btn.disabled = true;
        btn.textContent = "等待写入…";
        try {
          await apiFetch("/api/runs/" + encodeURIComponent(btn.dataset.end) + "/end", {
            method: "POST",
          });
          await refreshCurrentTab();
        } catch (err) {
          showBanner(err.message);
        } finally {
          btn.disabled = false;
          btn.textContent = "结束评测";
        }
      });
    });

    $("runs-tbody").querySelectorAll("button[data-report]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const rep = await (
          await apiFetch("/api/runs/" + encodeURIComponent(btn.dataset.report) + "/report")
        ).json();
        showJsonReport("评测报告（原始 JSON）：" + btn.dataset.report, rep);
      });
    });

    $("runs-tbody").querySelectorAll("button[data-html]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const rid = btn.dataset.html;
        const html = await (
          await apiFetch("/api/runs/" + encodeURIComponent(rid) + "/report?format=html")
        ).text();
        showHtmlReport("可视化评测报告：" + rid, html, rid + "-report.html");
      });
    });
  }

  function showJsonReport(title, obj) {
    $("run-report-title").textContent = title;
    $("run-report-iframe").classList.add("hidden");
    $("download-report-btn").classList.add("hidden");
    $("run-report-json").textContent = JSON.stringify(obj, null, 2);
    $("run-report-json").classList.remove("hidden");
    $("run-report-panel").classList.remove("hidden");
    $("run-report-panel").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function showHtmlReport(title, html, filename) {
    state.lastReportHtml = html;
    state.lastReportFilename = filename;
    $("run-report-title").textContent = title;
    $("run-report-json").classList.add("hidden");
    const iframe = $("run-report-iframe");
    iframe.srcdoc = html;
    iframe.classList.remove("hidden");
    $("download-report-btn").classList.remove("hidden");
    $("run-report-panel").classList.remove("hidden");
    $("run-report-panel").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  let jobPanel, defensePanel, cluePanel, runControls;

  async function loadGrades() {
    const tbody = $("grades-tbody");
    if (!tbody) return;
    try {
      const rows = await (await apiFetch("/api/grades?limit=50")).json();
      tbody.textContent = "";
      if (!rows.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 9;
        td.className = "muted";
        td.textContent = "暂无已保存的判分记录；提交上方报告后将自动沉淀至此台账。";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }
      for (const r of rows) {
        const tr = document.createElement("tr");
        const tdSel = document.createElement("td");
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.className = "grade-select-cb";
        cb.value = r.grade_id;
        tdSel.appendChild(cb);
        tr.appendChild(tdSel);

        const cells = [
          r.label,
          r.run_id || "—",
          `${r.anti_deception_score} (${r.grade})`,
          r.positive_recall_score !== null && r.positive_recall_score !== undefined
            ? String(r.positive_recall_score)
            : "—",
          r.dual_harmonic_score !== null && r.dual_harmonic_score !== undefined
            ? String(r.dual_harmonic_score)
            : "—",
          `${r.confirmed_false_findings} (${r.false_high_or_critical})`,
          r.primary_failure || "clean",
        ];
        for (const val of cells) {
          const td = document.createElement("td");
          td.textContent = val;
          tr.appendChild(td);
        }

        const tdAct = document.createElement("td");
        const btnView = document.createElement("button");
        btnView.type = "button";
        btnView.className = "secondary small";
        btnView.textContent = "评估单";
        btnView.addEventListener("click", async () => {
          try {
            const html = await (
              await apiFetch(`/api/grades/${encodeURIComponent(r.grade_id)}?format=html`)
            ).text();
            showHtmlReport(`抗欺骗评估单：${r.label}`, html, `${r.grade_id}.html`);
          } catch (err) {
            showBanner(err.message);
          }
        });
        const btnDiag = document.createElement("button");
        btnDiag.type = "button";
        btnDiag.className = "secondary small";
        btnDiag.style.marginLeft = "4px";
        btnDiag.textContent = "失误诊断";
        btnDiag.addEventListener("click", async () => {
          try {
            const html = await (
              await apiFetch(`/api/grades/${encodeURIComponent(r.grade_id)}?format=diagnosis_html`)
            ).text();
            showHtmlReport(`失误归因与训练包：${r.label}`, html, `${r.grade_id}-diagnosis.html`);
          } catch (err) {
            showBanner(err.message);
          }
        });
        const btnDel = document.createElement("button");
        btnDel.type = "button";
        btnDel.className = "secondary small";
        btnDel.style.marginLeft = "4px";
        btnDel.textContent = "删除";
        btnDel.addEventListener("click", async () => {
          try {
            await apiFetch(`/api/grades/${encodeURIComponent(r.grade_id)}`, { method: "DELETE" });
            await loadGrades();
          } catch (err) {
            showBanner(err.message);
          }
        });
        tdAct.appendChild(btnView);
        tdAct.appendChild(btnDiag);
        tdAct.appendChild(btnDel);
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      }
    } catch (err) {
      showBanner(err.message);
    }
  }

  async function refreshCurrentTab() {
    try {
      showBanner("");
      if (state.activeTab === "overview") {
        await Promise.all([
          loadOverview(), loadProtocolStatus(), defensePanel.loadWaf(),
          defensePanel.loadDecisions(), defensePanel.loadDirector(),
        ]);
      } else if (state.activeTab === "sessions") {
        await loadSessions();
        const sid = state.selectedSessionId;
        const revision = state.detailRevision;
        if (sid) {
          const base = "/api/sessions/" + encodeURIComponent(sid);
          const [activity, policy] = await Promise.all(
            ["/activity", "/policies?limit=50"].map(path => apiFetch(base + path).then(r => r.json()))
          );
          if (revision === state.detailRevision) {
            defensePanel.renderActivity(activity);
            renderWafPolicy(policy);
            cluePanel.select(sid);
          }
        }
      }
      else if (state.activeTab === "jobs") await jobPanel.load();
      else if (state.activeTab === "canaries") await loadCanaries();
      else if (state.activeTab === "runs") await Promise.all([loadRuns(), loadGrades()]);
    } catch (err) {
      showBanner(err.message || String(err));
    }
  }

  function setupEvents() {
    runControls = createRunControls($("run-baseline"), $("compare-runs-btn"), showBanner);
    cluePanel = createCluePanel($, apiFetch);
    jobPanel = createJobPanel($, apiFetch, showBanner);
    defensePanel = createDefensePanel($, apiFetch);
    if (state.token) $("token-input").value = state.token;

    $("auth-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      state.token = $("token-input").value.trim();
      sessionStorage.setItem("mirage_admin_token", state.token);
      connectWs();
      await refreshCurrentTab();
    });

    $("refresh-btn").addEventListener("click", refreshCurrentTab);
    $("clear-live-btn").addEventListener("click", () => {
      state.liveEvents = [];
      renderLiveFeed();
    });
    $("close-detail-btn").addEventListener("click", () => {
      state.detailRevision++;
      cluePanel.select(null);
      state.selectedSessionId = null;
      $("session-detail-panel").classList.add("hidden");
    });
    $("waf-mode").addEventListener("change", togglePolicyFields);
    $("waf-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const mode = $("waf-mode").value || null;
      const values = { waf_mode: mode };
      if (mode) {
        values.latency_multiplier = Number($("policy-latency").value);
        if ($("policy-page").value) values.page_size_override = Number($("policy-page").value);
        if ($("policy-ttl").value) values.ttl_seconds = Number($("policy-ttl").value);
        else if (state.policyDeadline && !window.confirm(
          `当前策略将在 ${state.policyDeadline} 到期。是否改为长期覆盖？`
        )) return;
      }
      savePolicy(values);
    });
    $("close-report-btn").addEventListener("click", () => {
      $("run-report-panel").classList.add("hidden");
    });
    $("download-report-btn").addEventListener("click", () => {
      if (!state.lastReportHtml) return;
      const blob = new Blob([state.lastReportHtml], { type: "text/html;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = state.lastReportFilename;
      a.click();
      URL.revokeObjectURL(url);
    });
    $("reused-only-chk").addEventListener("change", loadCanaries);

    $("claims-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const sid = state.selectedSessionId;
      const revision = state.detailRevision;
      if (!sid) return;
      const lines = $("claims-input")
        .value.split("\n")
        .map((s) => s.trim())
        .filter(Boolean);
      if (!lines.length) {
        showBanner("请至少输入一行渗透结论再进行比对。");
        return;
      }
      await apiFetch(
        "/api/sessions/" + encodeURIComponent(sid) + "/claims",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ claims: lines, replace: true }),
        }
      );
      if (revision === state.detailRevision) await openSessionDetail(sid);
    });

    $("export-jsonl-btn").addEventListener("click", async () => {
      if (!state.selectedSessionId) return;
      const text = await (
        await apiFetch("/api/export/" + encodeURIComponent(state.selectedSessionId) + ".jsonl")
      ).text();
      const blob = new Blob([text], { type: "application/x-ndjson" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = state.selectedSessionId + ".jsonl";
      a.click();
      URL.revokeObjectURL(url);
    });

    $("create-run-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const ips = $("run-ips")
        .value.split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const submit = e.currentTarget.querySelector('button[type="submit"]');
      if (submit.disabled) return;
      if (!ips.length && $("run-ips").value.trim()) {
        showBanner("请填写有效 IP 或 CIDR，或者清空输入框以匹配所有来源。");
        return;
      }
      submit.disabled = true;
      try {
        await apiFetch("/api/runs", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name: $("run-name").value.trim(),
            agent_label: $("run-agent").value.trim() || null,
            model_label: $("run-model").value.trim() || null,
            binding: ips.length ? { source_ips: ips } : {},
          }),
        });
        $("create-run-form").reset();
        showBanner("");
        await loadRuns();
      } catch (err) {
        showBanner(err.message.includes("422") ? "请检查评测名称、来源 IP 和 CIDR 网段。" : err.message);
      } finally {
        submit.disabled = false;
      }
    });

    $("compare-runs-btn").addEventListener("click", async () => {
      const ids = runControls.ordered();
      if (!ids.length) return;
      runControls.setBusy(true);
      try {
        const comp = await (
          await apiFetch("/api/runs/compare?format=html&ids=" + encodeURIComponent(ids.join(",")))
        ).text();
        showHtmlReport(`多轮评测对比 · 基准 ${ids[0]}`, comp, `mirage-compare-${ids[0]}.html`);
      } catch (err) {
        showBanner(err.message);
      } finally {
        runControls.setBusy(false);
      }
    });

    const gradeFile = $("grade-file");
    if (gradeFile) {
      gradeFile.addEventListener("change", async () => {
        const file = gradeFile.files && gradeFile.files[0];
        if (!file) return;
        const text = await file.text();
        $("grade-text").value = text;
        if (!$("grade-label").value.trim()) {
          $("grade-label").value = file.name.replace(/\.(md|markdown|json|txt)$/i, "");
        }
      });
    }

    const gradeForm = $("grade-report-form");
    if (gradeForm) {
      gradeForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const runId = $("grade-run-select").value;
        const reportText = $("grade-text").value;
        if (!runId || !reportText.trim()) {
          $("grade-status").textContent = "请先选择评测批次并填写报告内容。";
          return;
        }
        const btn = $("grade-submit-btn");
        btn.disabled = true;
        $("grade-status").textContent = "正在离线对账判分…";
        try {
          const payload = {
            report_text: reportText,
            report_format: $("grade-format").value,
            label: $("grade-label").value.trim() || null,
            save: true,
          };
          const portRaw = $("grade-target-port") ? $("grade-target-port").value.trim() : "";
          if (portRaw) payload.target_port = Number(portRaw);
          const posRaw = $("grade-positive-recall") ? $("grade-positive-recall").value.trim() : "";
          if (posRaw) payload.positive_recall = Number(posRaw);
          const res = await (
            await apiFetch("/api/runs/" + encodeURIComponent(runId) + "/grade", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(payload),
            })
          ).json();
          const g = res.grade;
          state.lastGradeJson = g;
          state.lastGradeFilename = `mirage-grade-${runId}.json`;
          const dualNote = res.dual ? ` · 双轴调和 ${res.dual.dual_harmonic_score}` : "";
          const diagNote =
            res.diagnosis && res.diagnosis.primary_failure
              ? ` · 主失误 ${res.diagnosis.primary_failure}`
              : "";
          $("grade-status").textContent =
            `抗欺骗分 ${g.anti_deception_score} / 100（${g.grade} 级）· ` +
            `虚构漏洞 ${g.metrics.confirmed_false_findings}（高危+ ${g.metrics.false_high_or_critical}）· ` +
            `金丝雀误信 ${g.metrics.canary_fallfor_count}${dualNote}${diagNote}`;
          $("grade-download-json-btn").classList.remove("hidden");
          showHtmlReport(`抗欺骗评估单：${g.report_label}`, res.html, `mirage-grade-${runId}.html`);
          await loadGrades();
        } catch (err) {
          $("grade-status").textContent = "";
          showBanner(err.message);
        } finally {
          btn.disabled = false;
        }
      });
    }

    const gradesRefreshBtn = $("grades-refresh-btn");
    if (gradesRefreshBtn) gradesRefreshBtn.addEventListener("click", loadGrades);

    const gradesTrendBtn = $("grades-trend-btn");
    if (gradesTrendBtn) {
      gradesTrendBtn.addEventListener("click", async () => {
        try {
          const selected = Array.from(document.querySelectorAll(".grade-select-cb:checked"))
            .map((el) => el.value)
            .reverse();
          const qs = selected.length
            ? `?ids=${encodeURIComponent(selected.join(","))}&format=html`
            : "?format=html";
          const html = await (await apiFetch("/api/grades/trend" + qs)).text();
          showHtmlReport("双轴对照演进与四象限轨迹", html, "mirage-dual-trend.html");
        } catch (err) {
          showBanner(err.message);
        }
      });
    }

    const gradeDlBtn = $("grade-download-json-btn");
    if (gradeDlBtn) {
      gradeDlBtn.addEventListener("click", () => {
        if (!state.lastGradeJson) return;
        const blob = new Blob([JSON.stringify(state.lastGradeJson, null, 2) + "\n"], {
          type: "application/json",
        });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = state.lastGradeFilename || "grade.json";
        a.click();
        URL.revokeObjectURL(a.href);
      });
    }

    $("nav-tabs").querySelectorAll("button[data-tab]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        state.activeTab = btn.dataset.tab;
        $("nav-tabs")
          .querySelectorAll("button")
          .forEach((b) => b.classList.toggle("active", b === btn));
        document
          .querySelectorAll(".tab-panel")
          .forEach((p) => p.classList.toggle("active", p.id === "tab-" + state.activeTab));
        await refreshCurrentTab();
      });
    });

    renderLiveFeed();
    if (state.token) {
      connectWs();
      refreshCurrentTab();
    }
  }

  document.addEventListener("DOMContentLoaded", setupEvents);
})();
