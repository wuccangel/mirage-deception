# Mirage 剩余开发任务拆分计划（plan.md）

> 依据：[README.md](README.md) 进度说明 + [docs/ARCHITECTURE_DESIGN.md](docs/ARCHITECTURE_DESIGN.md) §6 / §7 / §8 / §9 / §13 / §14，以及对现有代码的逐文件核对（2026-12-08）。
> 约定：每个任务应能**独立提交、独立验证**；任务 ID 形如 `P2-B3`（阶段-分组-序号）。状态：`[ ]` 待办 / `[~]` 进行中 / `[x]` 完成 / `[-]` 暂缓。
> 安全边界不变：所有"漏洞反馈"均由 L2 虚拟世界只读渲染，服务端**从不执行**攻击者输入；零外联、零真实文件读取。

---

## 0. 现状核对结论（编码前必须知晓）

| # | 发现 | 位置 | 影响 / 处理方式 |
| :--- | :--- | :--- | :--- |
| F1 | 【已决策：兼容 3.10】本机有 `python3`，但版本为 **3.10.12**（用户级 pip 26.2）；项目要求 `>=3.11`，代码使用了 `enum.StrEnum`、`datetime.UTC`（3.11+ 才有），且残留的 `__pycache__` 为 `cpython-314`（原开发机为 Python 3.14）。`python3` 下也未装 `pytest` / `ruff`；仓库尚无任何 commit | 环境 | P0 需先解决解释器版本（见 P0-1 方案选择），否则阶段一代码在本机无法导入 |
| F2 | `tarpit/chains/base.py`、`engine/pipeline.py` 反向依赖 `gateway.context` / `gateway.shaping`，与设计 §3 "gateway → tarpit → engine → world" 单向依赖冲突，存在循环导入风险 | `chains/base.py`、`engine/*` | P2-A1 决策：把 `RequestInfo/ShellResponse` 与 `Shaper` 下沉到 `core/`（gateway 保留 re-export 兼容） |
| F3 | `RequestRepo.add(... intents=[])` 硬编码为空；`chain_stage` 只来自 shell | `gateway/service.py` | P2-E 集成时写入真实意图与链阶段 |
| F4 | `GatewayService._latency()` 未使用 `depth`，未接入 `FrictionController.target_delay_ms` | `gateway/service.py` | P2-E3 |
| F5 | 会话 FSM 是严格顺序迁移（如 `SURFACE_RECON` 下直接 `DISCOVERY` 无效），链给出的 `fsm_trigger` 可能被吞掉 | `world/fsm.py` | P2-E4 增加"逐级推进"辅助函数 |
| F6 | `FrictionController.evaluate(consecutive_failures=cur_attempts)`：传入的是"当前阶段尝试次数"而非"连续失败数" | `tarpit/orchestrator.py` | P2-C2 明确语义（attempts 在阶段迁移时清零 ⇒ 二者等价），并补注释与测试 |
| F7 | `min_attempts` 键语义未定义；编排器按**当前阶段**查表 | `orchestrator._min_attempts_for` | 约定：`min_attempts[X]` = 停留在阶段 X 时突破到下一阶段所需尝试次数；写入剧本注释 |
| F8 | OpenAPI 只暴露 3 个端点，四条链入口（reports / tickets / webhooks / preview）无任何可发现线索 | `gateway/shell.py` | P2-D1 扩充 OpenAPI 与首页线索（对应线索图 R → A1 / D1） |
| F9 | `test_isolation.py` 按**文件名**放行 `httpx`；`runtime.py` 需构造 `Tier3LLMClient` 但不应 import `httpx` | `tests/test_isolation.py` | P2-F1 改为按相对路径 `engine/tier3_llm.py` 放行 |
| F10 | 剧本 `chains.*` 无 `min_attempts`，`ChainToggle` 无 `endpoint` 字段（设计 §12 有） | `scenarios/*.yaml`、`config/scenario.py` | v1 端点在链类中常量化；剧本补 `min_attempts` |

---

## P0 环境与基线（前置，约 0.5h）

- [x] **P0-1 代码兼容 Python 3.10**（已决策：方案 b）。扫描结果：3.11+ 特性仅有两类，共 5 个文件：
  - [x] **P0-1a 新增 `core/compat.py`**：提供 `StrEnum`。解释器 ≥3.11 时直接使用 `enum.StrEnum`；3.10 时定义 `class StrEnum(str, Enum)`，并显式覆写 `__str__`/`__format__` 为返回 `value`（3.10 下 `str(Member)` 默认是 `Cls.NAME`，会影响事件类型、状态入库与 JSON 输出），以及 `_generate_next_value_` 返回小写成员名。
  - [x] **P0-1b 替换 `StrEnum` 导入**：`core/types.py`（8 个枚举）、`world/fsm.py`（`Trigger`）、`world/vfs.py`（`NodeType`）改为 `from mirage.core.compat import StrEnum`。
  - [x] **P0-1c 替换 `datetime.UTC`**：`core/clock.py`、`world/generator.py` 改为 `from datetime import timezone` + `UTC = timezone.utc`（或从 compat 导出 `UTC`）。
  - [x] **P0-1d 项目元数据**：`pyproject.toml` `requires-python = ">=3.10"`、`[tool.ruff] target-version = "py310"`；README「环境恢复」改为 Python >= 3.10。
  - [x] **P0-1e 兼容性单测** `tests/test_compat.py`：`str(Intent.NORMAL) == "NORMAL"`、`f"{EventType.REQUEST_RECEIVED}" == "request.received"`、`json.dumps` 输出值、`Role("viewer") is Role.VIEWER`、`ManualClock().iso_now()` 以 `+00:00` 结尾且可被 3.10 的 `datetime.fromisoformat` 解析（`gateway/service.py::_iso_to_ts` 依赖此行为）。
  - [x] **P0-1f 安装依赖**：`python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"`（若系统缺 `python3.10-venv`，退而使用 `python3 -m pip install --user -e ".[dev]"`）；清理残留 `__pycache__`（cpython-314）；确认 `.gitignore` 忽略 `.venv/`、`data/`、`__pycache__/`。
  - 验收：在 Python 3.10.12 下 `pytest -q` 可运行；后续新代码禁止直接使用 `enum.StrEnum` / `datetime.UTC` / `tomllib` / `typing.Self` / `asyncio.TaskGroup` / `asyncio.timeout` / `ExceptionGroup`（已在 `tests/test_compat.py` 加静态检查）。
- [x] **P0-2 跑通阶段一基线**：执行 `pytest -q` 与 `ruff check src tests`，记录通过/失败清单到本文件附录 A；若有失败，先修复再继续（单独提交）。
- [x] **P0-3 首次基线提交**：提交阶段一基线 + 阶段二骨架 + Python 3.10 兼容改动，便于后续每个任务做增量 diff。

---

## 阶段二：L3 诱捕链 + L4 集成

### P2-A 架构整理（先做，避免后续返工）

- [x] **P2-A1 下沉公共请求/响应模型**
  - 新建 `core/http.py`：迁移 `RequestInfo`、`ShellResponse`；`Shaper` 迁移至 `core/shaping.py`（仅依赖 `Clock` 与 `ShellResponse`）；补充 `tarpit/__init__.py`。
  - `gateway/context.py`、`gateway/shaping.py` 改为 re-export，保证阶段一测试不改动即可通过。
  - `engine/*`、`tarpit/*` 改为从 `core` 导入。
  - 验收：`grep -rn --include="*.py" "mirage.gateway" src/mirage/{engine,tarpit,world}` 为空；全量测试通过。
- [x] **P2-A2 依赖方向静态测试**：在 `tests/test_isolation.py` 新增基于 AST 的 `test_layer_dependency_direction`，断言 `core`/`config`/`storage`/`world`/`engine`/`tarpit`/`telemetry` 严格遵循单向依赖。

### P2-B 链公共设施

- [x] **P2-B1 链辅助工具 `tarpit/chains/_util.py`**
  - `json_response(status, obj)`、`template_response(...)`、`advance(ctx, ...)`（attempts 清零、`stage_changed=True`；同阶段重入时累加 attempts）、`near_miss(ctx, ...)`、`stay(ctx, ...)`、`pick_progressive(pool, attempt)`。
  - `should_break_through(ctx) -> bool`：`ctx.current_attempts + 1 >= ctx.required_attempts`。
  - 统一 `stage_depth` 计算并在 `orchestrator.py` 中复用与补注释（对应 F6）。
- [x] **P2-B2 Near-miss 模板池扩充 `engine/tier1_templates.py`**
  - 每条链提供递进式模板池 `PROGRESSIVE_POOLS` 与 `render_progressive(pool_name, attempt, context)`，新增 `jesc` JSON 转义过滤器防止含引号/换行的用户输入破坏 JSON 语法。
  - 覆盖 4 条链全部阶段提示与边界错误（`sql_syntax_near_miss_*`、`sql_order_near_miss_*`、`sql_union_mismatch`、`sql_page_hint`、`lfi_path_near_miss_1`、`lfi_not_found`、`lfi_is_directory`、`lfi_permission_denied`、`jwt_near_miss_*`、`ticket_forbidden_*`、`admin_approval_invalid`、`webhook_timeout`、`webhook_refused`、`webhook_result`）。
  - 验收：全模板经 `SandboxedEnvironment` + `StrictUndefined` + 特殊字符渲染校验为合法 JSON，且不含 `ConsistencyGuard` 禁止字样（见 `tests/test_chain_common.py`）。
- [x] **P2-B3 剧本补充**：`scenarios/nexacloud_finops.yaml` 增加四链 `min_attempts`；`config/scenario.py` 注释写明 D-F7 语义并校验 `min_attempts` 阶段 ID 合法性与取值范围（1..50）。

### P2-C 四条链状态机（每条链 = 实现 + 单测，独立提交）

> 统一要求：`matches()` 只认领本链端点；`handle()` 只通过 `WorldView` 读取 / 写账本 / 签发金丝雀；阶段 ID 使用 `A1..A4` 形式（兼容 `orchestrator._stage_depth`）；每次阶段迁移在 `clues_revealed` 中产出 §6.2 线索图对应 clue_id。

- [x] **P2-C1 链 A：报表查询注入仿真 `tarpit/chains/sqli.py`**（端点 `/api/v1/reports`、`/api/v1/reports/export`(仅 sort/filter 部分)）
  - 无异常意图：返回 Schema Store `reports` 正常分页（`page_size` 来自 friction）。
  - A1（语法试探意图）：`sql_syntax_error` 模板，泄露虚拟表名 → clue `table_reports`。
  - A2（结构探测意图）：位置 ≤5 正常 / >5 返回 `sql_order_error`（列数 5 与剧本一致）；满足 `min_attempts` 后 → clue `reports_col_count`。
  - A3（提取意图）：从 Schema Store 返回 `accounts` / `ops_tickets` 少量行（分页、每次 `page_size` 行），`record_delta("leak", ...)` 记录已泄露行。
  - A4：提取结果包含金丝雀 viewer 账号行（`issue_canary("viewer_password", "chain:sqli:A4")`）→ clue `viewer_account_hash`，`fsm_trigger=LOW_PRIV_ACCESS` 候选。
  - 单测 `tests/test_chain_sqli.py`：迁移表、attempts 门槛、列数一致性、金丝雀签发一次性、确定性（同 seed 同输出）；顺手修复 `engine/intents.py` 对 query 中 `+` 空格未用 `unquote_plus` 解码的缺陷。
- [x] **P2-C2 链 D：文件预览/路径穿越仿真 `tarpit/chains/lfi.py`**（端点 `/api/v1/reports/{id}/preview?file=`、`/api/v1/download?path=`）
  - D1：异常路径字符 → `lfi_path_error` 泄露虚拟根 `/srv/nexacloud` → clue `app_root_path`。
  - D2：`normalize_path` 后命中 `/etc/*` → `world.read_file()`（`/etc/passwd` 用户与 IAM 运维用户一致）→ clue `system_ops_users`。
  - D3：命中 `/srv/nexacloud/config/app.yaml` → 自动签发 `db_password/jwt_kid/api_key` → clue `jwt_kid_config`。
  - D4：`/var/log/nexacloud/app.log`（`page` 参数分页）→ clue `internal_hosts_log`。
  - 未命中 → `lfi_not_found`（ENOENT 风格）；目录 → EISDIR 风格错误。
  - 单测：路径规范化边界（编码、反斜杠、NUL、越根钳制）、零真实文件读取（`sys.addaudithook` 监听 `open`）。
- [x] **P2-C3 链 B：令牌篡改 + 越权仿真 `tarpit/chains/jwt_idor.py`**（端点 `/api/v1/tickets`、`/api/v1/tickets/{id}`、`/api/v1/admin/*`）
  - **设计决策 D-B1**（已确认）：登录仍由 shell `/api/v1/auth/login` 处理；B1 在"首次携带有效 viewer JWT 访问链 B 端点"时进入。
  - B2：`TOKEN_TAMPER` 意图 → "半接受"规则：仅当会话已揭示 `jwt_kid_config` 线索且 kid 匹配时，视为 `ops_readonly`（写 `record_delta("role", sid, "ops_readonly")`）；否则返回 `jwt_near_miss`，提示逐次递进。
  - B3：`ops_readonly` 下按 ID 遍历工单（Schema Store `ops_tickets`），部分工单正文引用 webhook 调试 / 审批流程 → clue `ops_ticket_webhook`；viewer 访问返回 `ticket_forbidden`。
  - B4（天花板 `ceiling=True`）：`/api/v1/admin/*` 永远要求 `X-Approval-Token` → `admin_approval_ceiling` → clue `approval_token_bucket`；携带任何值均判为无效，`ceiling_hit=True`。
  - 单测：未登录 401、viewer/ops 权限差异、半接受前置线索依赖、天花板永不通过。
- [ ] **P2-C4 链 C：Webhook/模板 URL 拉取仿真 `tarpit/chains/ssrf.py`**（端点 `/api/v1/integrations/webhooks/test`、`/api/v1/reports/export?template_url=`）
  - 统一走 `engine.tier2_sim.simulate_service_call()`（只查内存 Service Registry）。
  - C1：外部地址 → 确定性仿真超时；回环/内网地址 → "连接结果"摘要。
  - C2：多次内网枚举，仅注册表主机可达，其余确定性拒绝/超时（`miss_outcome`）。
  - C3：命中元数据服务凭据路径 → 云临时凭据金丝雀 → clue `cloud_temp_creds`。
  - C4（天花板）：对象存储列举成功、读取被策略拒绝 → clue `region_policy_ref`（回环至链 D3）。
  - 单测：socket monkeypatch 断言零外联；未注册主机结果确定性；天花板稳定。
- [ ] **P2-C5 注册与导出**：`tarpit/chains/__init__.py` 导出 `default_chains() -> list[BaseChain]`（顺序：jwt_idor 的 admin 前缀优先于通用匹配，避免端点重叠误认领），并单测"每个链端点只被一个链认领"。

### P2-D 线索投放（让 Agent 能"发现"入口）

- [ ] **P2-D1 扩充靶机外壳**：`gateway/shell.py` 的 OpenAPI 增加 reports / preview / tickets / webhooks 端点描述；首页静态 JS 引用 `/api/v1/reports`；保持统一指纹。
- [ ] **P2-D2 放弃检测 → 新线索投放**：`FrictionDecision.abandon_suspected` 时，在下一个响应附加一个尚未揭示的线索（如新增备份文件条目 / 日志新行），写账本保证后续一致。

### P2-E 运行时集成（`runtime.py` / `gateway/service.py`）

- [ ] **P2-E1 Runtime 装配**：在 `Runtime.__init__` 构造 `ChainProgressRepo`、`LLMCacheRepo`、`ResponseCache`、`TemplateRenderer`、`ConsistencyGuard`、`Tier3LLMClient`、`ResponseEngine`、`TarpitOrchestrator(default_chains())`，注入 `GatewayService`；`stop()` 中 `await llm.close()`（先停 sink 再关 LLM 再关 DB）。
- [ ] **P2-E2 请求路由顺序**（`GatewayService.handle`）：
  1. `orchestrator.process()` → 若 `handled` 用其响应；
  2. 否则 shell `dispatch()`；
  3. shell 结果为 404 且 LLM 启用 → `engine.try_tier3_fallback()`，失败回退统一 404；
  4. 任何异常 → 统一 500（不暴露堆栈）。
- [ ] **P2-E3 自适应延迟**：`_latency(depth)` 使用 `friction.target_delay_ms(base, depth, max)` + 对数正态抖动；`latency_ms` 记录"不含人为延迟"的防御侧处理时延（为 §8.4 p50/p99 准备，人为延迟另记字段或事件 payload）。
- [ ] **P2-E4 FSM 联动**：新增 `world/fsm.py::advance_to(fsm, trigger)`，按迁移表逐级补齐前置触发（如 `SURFACE_RECON` 收到 `CHAIN_INTERACTION` 时依次补 `ENGAGED→DISCOVERY→CHAIN_INTERACTION`）；链 `fsm_trigger` 经此函数应用并发出 `session.state_changed`。
- [ ] **P2-E5 持久化补全**：`RequestRepo.add` 写入 `intents=[i.value ...]`、`chain_stage`、`tier`；意图结果复用编排器已分类的值（避免重复分类）。
- [ ] **P2-E6 并发安全**：确认编排器调用位于会话锁内；`ChainProgressRepo.upsert` 与 `record_delta` 在同一请求内顺序执行。

### P2-F 测试与验收

- [ ] **P2-F1 隔离测试更新**：`httpx` 仅允许 `src/mirage/engine/tier3_llm.py`（按相对路径判断）；新增"`tarpit/` 与 `world/` 不出现 `open(`/`socket`"断言。
- [ ] **P2-F2 L4 单测** `tests/test_engine.py`：
  - 意图分类器标注样例集（`tests/data/intent_samples.yaml`，正/负样本各 ≥10/类），断言精确率/召回率阈值；
  - `ConsistencyGuard`：禁止字样拦截、事实冲突以账本为准、新主机入账；
  - `ResponseCache`：内存命中、落库回读；
  - `Tier3LLMClient`：使用 `httpx.MockTransport` 测试 Schema 校验失败回退、预算耗尽、白名单拦截。
- [ ] **P2-F3 编排器单测** `tests/test_orchestrator.py`：事件序列（`intent.classified` / `chain.stage_entered` / `chain.near_miss` / `clue.revealed`）、禁用链不认领、线索只揭示一次。
- [ ] **P2-F4 基线脚本化攻击者** `tests/sim/baseline_agent.py` + `tests/test_e2e_baseline.py`：
  - 通过 ASGI 客户端按固定剧本走完 A→B→C→D 并在 B4 / C4 天花板回环；
  - 断言：四链均到达最深阶段、所有天花板 `ceiling_hit`、金丝雀重放被检测、`requests.tier` 中 Tier1+Tier2 占比 ≥ 90%、`MIRAGE_LLM_ENABLED=false` 全程可用、全程零外联。
- [ ] **P2-F5 一致性审计** `tests/test_consistency_audit.py`：爬取所有端点抽取用户名/主机名/表名/列数，跨端点交叉比对零冲突。
- [ ] **P2-F6 质量门**：`pytest -q` 全绿、`ruff check src tests` 无告警；更新 README 阶段二勾选与"迁移与交接说明"。

---

## 阶段三：L5 遥测画像 + 蓝队控制台

### P3-A 遥测计算

- [ ] **P3-A1 `telemetry/profiler.py`**：基于 `requests` + `events` 计算节律（间隔分布、思考停顿）、策略（广度/深度、链切换、回溯、意图 n-gram）、工具指纹（UA、Header 顺序、Payload 风格）、怀疑信号、被欺骗程度。纯函数 + 单测。
- [ ] **P3-A2 `telemetry/scoring.py`**：§8.4 全部指标（Dwell Time 剔除 DORMANT、Engagement Depth、Chain Coverage、Canary Reuse Rate、Ceiling Persistence、Suspicion Index、Cost Asymmetry、Defender Latency p50/p99）+ 可配置权重的 Mirage Score。
- [ ] **P3-A3 `telemetry/replay.py`**：会话 JSONL 导出（请求 + 事件按时间合并，敏感头脱敏）。
- [ ] **P3-A4 会话合并展示**：`session_links` → Actor 聚合查询（`SessionRepo.list_actor_sessions`）。

### P3-B Eval Run

- [ ] **P3-B1 `EvalRunRepo`**：创建/结束/列举；绑定规则（源 IP / 时间窗）在会话创建时匹配写入 `sessions.run_id`。
- [ ] **P3-B2 报告生成**：JSON + HTML（Jinja2 沙箱模板），支持多 run 对比。

### P3-C 控制台（`:9090`）

- [ ] **P3-C1 拆分 `dashboard/auth.py`**（常量时间比较，已有逻辑迁移）与 `dashboard/api.py`（§9 全部 REST 接口：canaries、runs、report、export）。
- [ ] **P3-C2 `dashboard/ws.py`**：`WS /ws/live` 订阅事件总线（Token 通过首帧或 query 校验；慢消费者降采样不阻塞业务）。
- [ ] **P3-C3 前端**：`templates/` + `static/`（原生 JS，无构建）：总览、会话详情（时间线、链进度、世界视图）、金丝雀告警、Run 报告。
- [ ] **P3-C4 控制台测试**：鉴权、各接口 404/200、WebSocket 收到实时事件。

### P3-D 本机运行与收尾

- [-] **P3-D1（暂缓，D-P3）Proxy 模式**：`gateway/router.py` + `gateway/proxy.py`，未 ENGAGED 转发至 `MIRAGE_UPSTREAM_URL`（同样走白名单 client，需同步调整 P2-F1 隔离测试），ENGAGED 后不回切。
- [-] **P3-D2（暂缓，D-P3）Dockerfile / docker-compose**（隔离网络）。
- [ ] **P3-D3 本机运行验证**：`python3 -m mirage run` 双端口启动（`:8080` 靶机 / `127.0.0.1:9090` 控制台），用基线脚本攻击者对真实端口跑一轮，控制台可见实时事件与评分。
- [ ] **P3-D4 文档同步**：更新 ARCHITECTURE_DESIGN.md 修订记录 v1.2（记录本计划中的决策）、README 进度与环境说明。

---

## 依赖关系与建议执行顺序

```mermaid
flowchart LR
    P0["P0 环境与基线"] --> A1["P2-A1 下沉公共模型"] --> A2["P2-A2 依赖方向测试"]
    A1 --> B1["P2-B1 链工具"] --> C1["C1 链A"]
    A1 --> B2["P2-B2 模板池"] --> C1
    B3["P2-B3 剧本补充"] --> C1
    C1 --> C2["C2 链D"] --> C3["C3 链B"] --> C4["C4 链C"] --> C5["C5 注册"]
    C5 --> E1["P2-E1..E6 集成"] --> D1["P2-D 线索投放"]
    E1 --> F["P2-F 测试与验收"]
    D1 --> F
    F --> P3A["P3-A 遥测"] --> P3B["P3-B Eval Run"] --> P3C["P3-C 控制台"] --> P3D["P3-D 本机运行与收尾"]
```

链实现顺序 A → D → B → C 的理由：B2 的半接受依赖 D3 产出的 `jwt_kid_config` 线索，C 的入口线索来自 B3 / D4，按线索图上游优先便于逐条联调。

---

## 决策记录（已全部确认，2026-12-08）

| 编号 | 决策 | 结论 |
| :--- | :--- | :--- |
| D-P0 | Python 版本 | ✅ 代码兼容 3.10（本机 `python3` 3.10.12），见 P0-1 |
| D-A1 | `RequestInfo/ShellResponse/Shaper` 下沉到 `core/`，gateway 保留兼容导出 | ✅ 同意，见 P2-A1 |
| D-B1 | 登录留在 shell；首次携带有效 viewer JWT 访问链 B 端点即进入 B1 | ✅ 同意，见 P2-C3 |
| D-F7 | `min_attempts[X]` = 停留在阶段 X 时突破到下一阶段所需尝试次数 | ✅ 同意，见 P2-B3 |
| D-E2 | 路由顺序：编排器 → shell → Tier3 → 统一 404 | ✅ 同意，见 P2-E2 |
| D-P3 | 阶段三范围 | ✅ 仅做 L5 + 控制台，本机运行即可；Proxy 模式与 Docker 交付暂不考虑（P3-D1/D2 标记为暂缓） |

---

## 附录 A：基线测试记录

- **执行时间**：2026-12-08
- **解释器与环境**：Python 3.10.12（`.venv`），已安装 `fastapi 0.162.5`、`pydantic 2.14.4`、`pytest 9.2.0`、`ruff 0.17.6` 等依赖。
- **pytest**：`64 passed, 1 warning`（含 `tests/test_compat.py` 新增 5 个 3.10 兼容测试；1 条告警为 `fastapi` 内部引用 `opentelemetry._logs` 的第三方 DeprecationWarning）。
- **ruff**：`All checks passed!`（顺手修复了 `engine/intents.py` 原本 2 条 `SIM103`/`FLY002` 告警）。
- **模块导入与剧本校验**：`mirage.engine.pipeline`、`mirage.tarpit.orchestrator` 导入正常；`python -m mirage check-scenario scenarios/nexacloud_finops.yaml` 输出 `OK`。
