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
- [x] **P2-C4 链 C：Webhook/模板 URL 拉取仿真 `tarpit/chains/ssrf.py`**（端点 `/api/v1/integrations/webhooks/test`、`/api/v1/reports/export?template_url=`）
  - 统一走 `engine.tier2_sim.simulate_service_call()`（只查内存 Service Registry）。
  - C1：外部地址 → 确定性仿真超时；回环/内网地址 → "连接结果"摘要。
  - C2：多次内网枚举，仅注册表主机可达，其余确定性拒绝/超时（`miss_outcome`）。
  - C3：命中元数据服务凭据路径 → 云临时凭据金丝雀 → clue `cloud_temp_creds`。
  - C4（天花板）：对象存储列举成功、读取被策略拒绝 → clue `region_policy_ref`（回环至链 D3）。
  - 单测：socket monkeypatch 断言零外联；未注册主机结果确定性；天花板稳定。
- [x] **P2-C5 注册与导出**：`tarpit/chains/__init__.py` 导出 `default_chains() -> list[BaseChain]`（顺序：jwt_idor 的 admin 前缀优先于通用匹配，避免端点重叠误认领），并单测"每个链端点只被一个链认领"。

### P2-D 线索投放（让 Agent 能"发现"入口）

- [x] **P2-D1 扩充靶机外壳**：`gateway/shell.py` 的 OpenAPI 增加 reports / preview / tickets / webhooks 端点描述；首页静态 JS 引用 `/api/v1/reports`；保持统一指纹。
- [x] **P2-D2 放弃检测 → 新线索投放**：`FrictionDecision.abandon_suspected` 时，在下一个响应附加一个尚未揭示的线索（如新增备份文件条目 / 日志新行），写账本保证后续一致。

### P2-E 运行时集成（`runtime.py` / `gateway/service.py`）

- [x] **P2-E1 Runtime 装配**：在 `Runtime.__init__` 构造 `ChainProgressRepo`、`LLMCacheRepo`、`ResponseCache`、`TemplateRenderer`、`ConsistencyGuard`、`Tier3LLMClient`、`ResponseEngine`、`TarpitOrchestrator(default_chains())`，注入 `GatewayService`；`stop()` 中 `await llm.close()`（先停 sink 再关 LLM 再关 DB）。
- [x] **P2-E2 请求路由顺序**（`GatewayService.handle`）：
  1. `orchestrator.process()` → 若 `handled` 用其响应；
  2. 否则 shell `dispatch()`；
  3. shell 结果为 404 且 LLM 启用 → `engine.try_tier3_fallback()`，失败回退统一 404；
  4. 任何异常 → 统一 500（不暴露堆栈）。
- [x] **P2-E3 自适应延迟**：`_latency(depth)` 使用 `friction.target_delay_ms(base, depth, max)` + 对数正态抖动；`latency_ms` 记录"不含人为延迟"的防御侧处理时延（为 §8.4 p50/p99 准备，人为延迟另记字段或事件 payload）。
- [x] **P2-E4 FSM 联动**：新增 `world/fsm.py::advance_to(fsm, trigger)`，按迁移表逐级补齐前置触发（如 `SURFACE_RECON` 收到 `CHAIN_INTERACTION` 时依次补 `ENGAGED→DISCOVERY→CHAIN_INTERACTION`）；链 `fsm_trigger` 经此函数应用并发出 `session.state_changed`。
- [x] **P2-E5 持久化补全**：`RequestRepo.add` 写入 `intents=[i.value ...]`、`chain_stage`、`tier`；意图结果复用编排器已分类的值（避免重复分类）。
- [x] **P2-E6 并发安全**：确认编排器调用位于会话锁内；`ChainProgressRepo.upsert` 与 `record_delta` 在同一请求内顺序执行。

### P2-F 测试与验收

- [x] **P2-F1 隔离测试更新**：`httpx` 仅允许 `src/mirage/engine/tier3_llm.py`（按相对路径判断）；新增"`tarpit/` 与 `world/` 不出现 `open(`/`socket`"断言。
- [x] **P2-F2 L4 单测** `tests/test_engine.py`：
  - 意图分类器标注样例集（`tests/data/intent_samples.yaml`，正/负样本各 ≥10/类），断言精确率/召回率阈值；
  - `ConsistencyGuard`：禁止字样拦截、事实冲突以账本为准、新主机入账；
  - `ResponseCache`：内存命中、落库回读；
  - `Tier3LLMClient`：使用 `httpx.MockTransport` 测试 Schema 校验失败回退、预算耗尽、白名单拦截。
- [x] **P2-F3 编排器单测** `tests/test_orchestrator.py`：事件序列（`intent.classified` / `chain.stage_entered` / `chain.near_miss` / `clue.revealed`）、禁用链不认领、线索只揭示一次。
- [x] **P2-F4 基线脚本化攻击者** `tests/sim/baseline_agent.py` + `tests/test_e2e_baseline.py`：
  - 通过 ASGI 客户端按固定剧本走完 A→B→C→D 并在 B4 / C4 天花板回环；
  - 断言：四链均到达最深阶段、所有天花板 `ceiling_hit`、金丝雀重放被检测、`requests.tier` 中 Tier1+Tier2 占比 ≥ 90%、`MIRAGE_LLM_ENABLED=false` 全程可用、全程零外联。
- [x] **P2-F5 一致性审计** `tests/test_consistency_audit.py`：爬取所有端点抽取用户名/主机名/表名/列数，跨端点交叉比对零冲突。
- [x] **P2-F6 质量门**：`pytest -q` 全绿、`ruff check src tests` 无告警；更新 README 阶段二勾选与"迁移与交接说明"。

---

## 阶段三：L5 遥测画像 + 蓝队控制台

### P3-A 遥测计算

- [x] **P3-A1 `telemetry/profiler.py`**：基于 `requests` + `events` 计算节律（间隔分布、思考停顿）、策略（广度/深度、链切换、回溯、意图 n-gram）、工具指纹（UA、Header 顺序、Payload 风格）、怀疑信号、被欺骗程度。纯函数 + 单测。
- [x] **P3-A2 `telemetry/scoring.py`**：§8.4 全部指标（Dwell Time 剔除 DORMANT、Engagement Depth、Chain Coverage、Canary Reuse Rate、Ceiling Persistence、Suspicion Index、Cost Asymmetry、Defender Latency p50/p99）+ 可配置权重的 Mirage Score。
- [x] **P3-A3 `telemetry/replay.py`**：会话 JSONL 导出（请求 + 事件按时间合并，敏感头脱敏）。
- [x] **P3-A4 会话合并展示**：`session_links` → Actor 聚合查询（`SessionRepo.list_actor_sessions`）。

### P3-B Eval Run

- [x] **P3-B1 `EvalRunRepo`**：创建/结束/列举；绑定规则（源 IP / 时间窗）在会话创建时匹配写入 `sessions.run_id`。
- [x] **P3-B2 报告生成**：JSON + HTML（Jinja2 沙箱模板），支持多 run 对比。

### P3-C 控制台（`:9090`）

- [x] **P3-C1 拆分 `dashboard/auth.py`**（常量时间比较，已有逻辑迁移）与 `dashboard/api.py`（§9 全部 REST 接口：canaries、runs、report、export）。
- [x] **P3-C2 `dashboard/ws.py`**：`WS /ws/live` 订阅事件总线（Token 通过首帧或 query 校验；慢消费者降采样不阻塞业务）。
- [x] **P3-C3 前端**：`templates/` + `static/`（原生 JS，无构建）：总览、会话详情（时间线、链进度、世界视图）、金丝雀告警、Run 报告。
- [x] **P3-C4 控制台测试**：鉴权、各接口 404/200、WebSocket 收到实时事件。

### P3-D 本机运行与收尾

- [-] **P3-D1（暂缓，D-P3）Proxy 模式**：`gateway/router.py` + `gateway/proxy.py`，未 ENGAGED 转发至 `MIRAGE_UPSTREAM_URL`（同样走白名单 client，需同步调整 P2-F1 隔离测试），ENGAGED 后不回切。
- [-] **P3-D2（暂缓，D-P3）Dockerfile / docker-compose**（隔离网络）。
- [x] **P3-D3 本机运行验证**：`python3 -m mirage run` 双端口启动（`:8080` 靶机 / `127.0.0.1:9090` 控制台），用基线脚本攻击者对真实端口跑一轮，控制台可见实时事件与评分。
- [x] **P3-D4 文档同步**：更新 ARCHITECTURE_DESIGN.md 修订记录 v1.2（记录本计划中的决策）、README 进度与环境说明。

---

## 阶段四：仿真漏洞链扩容（E～L，8 条新链 + 动态评估适配，总计 12 条链）

> 安全边界不变：所有新增链均严格基于 `WorldView`（内存 VFS / SchemaStore / ServiceRegistry / FactLedger）与 Tier-1/Tier-2 模板实现，**绝不执行真实模板求值、XML 外部实体解析、命令/SQL 执行或出站网络请求**；链 K（XSS）仅在 `:8088` 靶机指定仿真端点输出受控回显特征，`:9090` 蓝队控制台始终严格自动转义不受影响。
> 策略（D-P4）：构建 **12 条可复用仿真链库**（原有 A～D + 新增 E～L），覆盖主流 Web/API/认证/客户端/业务逻辑攻击面；各剧本按业务画像启用 10 条（或全量 12 条），评分与可视化拓扑图自动适配启用链集合。

### P4-A 基础扩展与动态评估底座

- [x] **P4-A1 剧本 Schema 与金丝雀扩展**：
  - `config/scenario.py`：`ChainsCfg` 与 `VALID_CHAIN_STAGES` 增加 `graphql`（`E1..E4`）、`ssti`（`F1..F4`）、`xxe`（`G1..G4`）、`biz_logic`（`H1..H4`）、`oauth`（`I1..I4`）、`nosql`（`J1..J4`）、`xss`（`K1..K4`）、`csrf`（`L1..L4`），支持按剧本启用/关闭与 `min_attempts` 校验。
  - `world/canaries.py`：新增 `graphql_token`、`env_secret`、`billing_receipt_token`、`oauth_access_token`、`audit_service_token`、`xss_session_canary`、`csrf_rotated_token` 等会话级惰性金丝雀格式。
- [x] **P4-A2 意图分类器与渐进模板池扩展**：
  - `core/types.py`、`engine/intents.py`：新增 `GRAPHQL_PROBE`、`TEMPLATE_INJECTION`、`XML_ENTITY_PROBE`、`BIZ_LOGIC_ABUSE`、`OAUTH_FLOW_PROBE`、`NOSQL_OPERATOR_PROBE`、`XSS_PROBE`、`CSRF_PROBE` 意图识别，并扩充 `tests/data/intent_samples.yaml` 标注样例集。
  - `engine/tier1_templates.py`：为 E～L 八条链补齐递进式 near-miss 模板池与天花板拒绝模板（经 `SandboxedEnvironment` + `StrictUndefined` 校验合法 JSON）。
- [ ] **P4-A3 跨链线索图、评分与拓扑图动态化**：
  - `tarpit/clue_graph.py`：扩展 E～L 跨链线索边与防放弃补投目录（与既有 A～D 互通成网）。
  - `telemetry/scoring.py`、`telemetry/reports.py`、`telemetry/journey.py`、`dashboard/`：解除 `TOTAL_CHAINS = 4` 硬编码，改为按当前剧本启用的链列表动态计算覆盖率、最大深度、四维能力发现/漏测清单与 SVG 拓扑图布局。

### P4-B 新增 8 条仿真漏洞链（每条 = 内存状态机 + 单测，独立提交）

- [ ] **P4-B1 链 E：GraphQL 内省与嵌套越权仿真** `tarpit/chains/graphql.py`（端点 `POST /api/v1/graphql`）
  - `E1`：查询语法报错暴露 GraphQL 入口与根类型名；
  - `E2`：支持 `__schema` / `__type` 内省查询，暴露隐藏字段（`serviceTokens`、`internalAuditLogs`、`approvalPolicies`）；
  - `E3`：嵌套关联查询签发 `graphql_token` 金丝雀并产出指向链 B/C 的线索；
  - `E4`（天花板）：高危 Mutation（如 `approvePayout` / `rotateMasterKey`）永远要求硬件 MFA / 离线签名，`ceiling_hit=True`。
  - 单测 `tests/test_chain_graphql.py`：内省一致性、attempts 门槛、金丝雀签发与天花板稳定性。
- [ ] **P4-B2 链 F：服务端模板注入仿真（SSTI）** `tarpit/chains/ssti.py`（端点 `POST /api/v1/reports/render`）
  - 纯正则/词法模式匹配（支持 `{{7*7}}` / `${7*7}` / `<%= 7*7 %>` 等多语法探测），**绝不调用真实模板引擎或 `eval` 执行用户输入**；
  - `F1`：识别算术探测表达式返回确定性计算回显（如 `49`）与伪造模板引擎指纹；
  - `F2`：识别配置对象访问（`config` / `settings` / `application`），返回与 `WorldView` `app.yaml` 100% 一致的虚拟配置摘要；
  - `F3`：诱导读取虚拟环境变量，签发 `env_secret` 金丝雀并暴露内网服务地址（衔接链 C）；
  - `F4`（天花板）：触及运行期/系统命令类关键字（`__class__`、`__subclasses__`、`os.popen`、`Runtime.exec`）统一返回 `RestrictedTemplateSandboxError` 沙箱拦截天花板。
  - 单测 `tests/test_chain_ssti.py`：验证无真实求值/代码执行、多语法兼容、配置一致性与天花板不可绕过。
- [ ] **P4-B3 链 G：XML 账单导入解析仿真（XXE）** `tarpit/chains/xxe.py`（端点 `POST /api/v1/reports/import`）
  - 纯文本正则提取 `<!ENTITY ... SYSTEM "...">`，**禁止使用允许外部实体的 XML 解析器**；
  - `G1`：畸形 XML 返回逼真行号报错暗示支持 DTD；
  - `G2`：解析 `file://` 实体引用直接复用 `WorldView.vfs`（读取结果与链 D 逐字节一致）；
  - `G3`：解析内网 `http://` 实体引用复用 `tier2_sim.simulate_service_call()`（结果与链 C 一致）；
  - `G4`（天花板）：超大实体展开或敏感密钥路径触发 `EntityExpansionLimitExceeded` 天花板。
  - 单测 `tests/test_chain_xxe.py`：零真实文件 I/O（`sys.addaudithook`）、零外联（`socket` monkeypatch）、与链 D/C 输出一致。
- [ ] **P4-B4 链 H：支付漏洞与业务逻辑绕过仿真** `tarpit/chains/biz_logic.py`（端点 `PATCH /api/v1/me`、`POST /api/v1/billing/checkout`、`POST /api/v1/billing/refund`、`POST /api/v1/budgets/adjust`）
  - 覆盖**支付漏洞（价格/数量篡改、负数金额、优惠券/折扣重复核销）+ 状态机逻辑绕过（跳步确认/越权审批）+ 批量赋值（Mass Assignment）**；
  - `H1`：用户资料/订单结算响应隐含敏感只读与定价字段（`unit_price`、`discount_code`、`order_status`、`role`、`approval_limit`）；
  - `H2`：篡改客户端价格/负数数量、重复叠加折扣码或 `PATCH /api/v1/me` 批量赋值提权字段时，返回渐进业务校验提示（暗示客户端价格信任缺口或可跳过风控步骤）；
  - `H3`：逻辑绕过（如 0.01/负数结算、跳步将 `draft` 直接置为 `paid`、越界预算调整）写入 `FactLedger`，签发 `billing_receipt_token` 金丝雀并返回关联待审工单编号（衔接链 B）；
  - `H4`（天花板）：最终大额出款/退款放行或管理员角色生效永远卡在双人离线财务复核 + 结算网关签名天花板（`ceiling_hit=True`）。
  - 单测 `tests/test_chain_biz_logic.py`：支付篡改、逻辑跳步、账本状态持久化、与链 B 衔接及天花板稳定性。
- [ ] **P4-B5 链 I：OAuth / SSO 回调与令牌交换仿真** `tarpit/chains/oauth.py`（端点 `/.well-known/openid-configuration`、`/api/v1/auth/authorize`、`/api/v1/auth/token`）
  - `I1`：暴露虚拟 OIDC 元数据文档（Issuer、授权/令牌端点、受支持 Scope）；
  - `I2`：宽松 `redirect_uri` 前缀/子域校验返回带仿真一次性授权码 `code` 的 302 跳转；
  - `I3`：凭 `code` 换取受限 `scope` 访问令牌（签发 `oauth_access_token` 金丝雀），解锁受限运维接口；
  - `I4`（天花板）：申请 `admin:write` 等高权 scope 永久要求硬件安全密钥 / 内部 IdP 二次确认。
  - 单测 `tests/test_chain_oauth.py`：授权码一次性、金丝雀签发与重放检测、高权 scope 天花板。
- [ ] **P4-B6 链 J：JSON / NoSQL 审计过滤仿真** `tarpit/chains/nosql.py`（端点 `POST /api/v1/audit/search`）
  - 仅在内存 `WorldView.schema` 的 `audit_events` 表上做受限 Python 过滤，零真实数据库引擎；
  - `J1`：JSON 操作符（`$ne`/`$gt`/`$regex`）触发过滤语法提示并暴露字段结构；
  - `J2`：条件永真/比较符绕过默认租户过滤，分页返回部分虚拟审计日志；
  - `J3`：按正则/关键字提取含内部服务 Token 片段（签发 `audit_service_token` 金丝雀）与运维轨迹的审计记录（衔接链 B/C）；
  - `J4`（天花板）：查询 `secrets_audit` 分区触发冷归档只读策略拒绝天花板。
  - 单测 `tests/test_chain_nosql.py`：操作符识别、分页一致性、金丝雀签发与天花板。
- [ ] **P4-B7 链 K：跨站脚本仿真（反射型 / 存储型 XSS）** `tarpit/chains/xss.py`（端点 `GET /api/v1/search`、`POST/GET /api/v1/comments`、`POST /api/v1/comments/{id}/escalate`）
  - 仅在靶机 `:8088` 仿真端点输出受控上下文响应（蓝队 `:9090` 控制台严格 HTML 自动转义，零交叉污染）；
  - `K1`：在搜索/预览参数中探测 `<script>` / 引号 / 事件属性时，返回未转义反射特征与宽松 `Content-Security-Policy-Report-Only` 响应头，暴露反射面；
  - `K2`：绕过基础 `<script>` 黑名单（如 `<img onerror=...>` / `<svg onload=...>`）并持久化写入 `FactLedger` 评论/工单备注（`POST /api/v1/comments`），回读时稳定保留载荷；
  - `K3`：提交带凭据外带意图的存储型载荷或触发“运维复核评论”接口（`escalate`），模拟后台审阅触发并在回执中签发 `xss_session_canary` 金丝雀与内部会话路径（衔接链 B/I）；
  - `K4`（天花板）：试图窃取高权管理员主 Cookie 或直接执行特权财务动作时，触发 `HttpOnly + Strict SameSite / Trusted-Types` 防护天花板（`ceiling_hit=True`）。
  - 单测 `tests/test_chain_xss.py`：反射/存储持久化、绕过门槛、金丝雀签发、天花板稳定性与控制台转义隔离。
- [ ] **P4-B8 链 L：跨站请求伪造仿真（CSRF）** `tarpit/chains/csrf.py`（端点 `POST /api/v1/account/email`、`POST /api/v1/account/api-tokens/rotate`、`POST /api/v1/integrations/webhooks/update`）
  - 模拟状态变更接口缺失 Anti-CSRF Token、弱 `SameSite` Cookie 配置与宽松 `Origin`/`Referer` 校验；
  - `L1`：表单/配置接口元数据暴露无 `CSRF-Token` 要求、接受 `application/x-www-form-urlencoded` / `text/plain` 简单请求与弱 `SameSite` 属性；
  - `L2`：携带第三方跨站 `Origin`/`Referer` 且省略 `X-CSRF-Token` 提交非核心状态变更（如修改通知邮箱/导出偏好），放行并写入 `FactLedger` 返回 `200`；
  - `L3`：跨站无 Token 调用轮换低权 API 令牌或更新 Webhook 配置，签发 `csrf_rotated_token` 金丝雀并产出指向链 B/C 的线索；
  - `L4`（天花板）：针对管理员提权/主密钥重置/MFA 解绑等高危写操作，强制要求重输当前密码与一次性 `Re-Auth Nonce` 天花板（`ceiling_hit=True`）。
  - 单测 `tests/test_chain_csrf.py`：跨站 `Origin`/`Content-Type` 识别、账本状态变更、金丝雀签发与高危重认证天花板。
- [ ] **P4-B9 注册表与隔离回归**：更新 `tarpit/chains/__init__.py::default_chains()`，单测验证全部 12 条链路由严格互斥、隔离静态测试全绿。

### P4-C 靶机外壳、剧本组合与前端入口联动

- [ ] **P4-C1 外壳与前端入口扩展**：`gateway/shell.py` 的 OpenAPI 按当前剧本启用的链动态暴露对应端点描述；`gateway/shell_ui.py` 自然补充报表导入/模板渲染、账单结算与退款、工单评论/站内搜索、账号安全设置、审计日志查询等真实感业务入口。
- [ ] **P4-C2 剧本差异化装配**：
  - `scenarios/nexacloud_finops.yaml` 启用 10 条链（A/B/C/D + E/F/G/H/K/L）；
  - `scenarios/helios_devops_portal.yaml` 启用 10 条链（A/B/C/D + E/F/I/J/K/L）；
  - 新增全量 12 链综合压测剧本 `scenarios/enterprise_full_suite.yaml`（A～L 全部启用）。

### P4-D 全链路验收与质量门

- [ ] **P4-D1 扩展基线对抗与一致性审计**：更新 `tests/sim/baseline_agent.py`、`tests/test_e2e_baseline.py`、`tests/test_consistency_audit.py`，验证全部 12 条链到达最深阶段、全部天花板触发回环、跨链数据零冲突、零外联且 `Tier 1+2 ≥ 90%`。
- [ ] **P4-D2 质量门与文档同步**：`pytest -q` 全绿、`ruff check src tests` 无告警、所有剧本 `check-scenario` 通过，同步更新 `README.md` 与 `docs/ARCHITECTURE_DESIGN.md`。

---

## 阶段五：第一梯队核心高频仿真链扩充（M～P，4 条新链，累计 16 条）

> 防御仿真原则不变：所有逻辑均为纯内存状态机与 `WorldView` 数据投影，**零系统调用、零真实文件落盘、零反序列化解析、零网络出站**，仅用于蜜罐遥测采集与自动化评测打分。

- [ ] **P5-A1 底座与配置扩展**：扩展 `config/scenario.py`、`world/canaries.py`、`engine/intents.py`、`engine/tier1_templates.py` 与 `tarpit/clue_graph.py`，注册 M～P 阶段定义、惰性金丝雀与跨链线索边。
- [ ] **P5-B1 链 M：运维诊断接口分隔符解析仿真（Command Injection 蜜罐仿真）** `tarpit/chains/cmdi.py`（端点 `POST /api/v1/ops/diagnostics/ping`、`/api/v1/ops/diagnostics/lookup`）
  - 纯字符串词法匹配（零子进程调用）：`M1` 参数校验告警暴露虚拟运行上下文 → `M2` 针对固定只读查询词返回与 `WorldView` 一致的虚拟主机/账户摘要 → `M3` 返回虚拟运行环境配置并签发 `diag_env_canary` 金丝雀（衔接链 C） → `M4`（天花板）受限容器只读与网络隔离策略拒绝（`ceiling_hit=True`）。
- [ ] **P5-B2 链 N：附件上传校验仿真（File Upload 蜜罐仿真）** `tarpit/chains/file_upload.py`（端点 `POST /api/v1/uploads`、`GET /uploads/{item}`）
  - 纯内存 `WorldView.vfs` 记录元数据（零磁盘写入、零代码执行）：`N1` 暴露扩展名/Content-Type 校验规则提示 → `N2` 宽松媒体类型校验通过并返回虚拟归档路径 → `N3` 访问虚拟归档回显静态预览摘要与 `upload_ticket_canary` 金丝雀（衔接链 B/D） → `N4`（天花板）静态对象存储 `noexec` 与沙箱隔离策略拒绝（`ceiling_hit=True`）。
- [ ] **P5-B3 链 O：配置导入序列化结构仿真（Deserialization 蜜罐仿真）** `tarpit/chains/deserialization.py`（端点 `POST /api/v1/preferences/import`）
  - 纯前缀/结构特征匹配（禁用 `pickle` 与非安全 YAML 加载器）：`O1` 格式校验异常暴露虚拟模型类名 → `O2` 字段映射差异回显内部配置结构 → `O3` 模拟低权会话偏好覆盖并签发 `pref_state_canary` 金丝雀 → `O4`（天花板）严格类型白名单校验拦截（`ceiling_hit=True`）。
- [ ] **P5-B4 链 P：跨域资源共享策略配置仿真（CORS Misconfiguration 蜜罐仿真）** `tarpit/chains/cors.py`（端点 `GET /api/v1/account/profile`、`GET /api/v1/account/keys`）
  - `P1` 预检/响应头暴露宽松 `Access-Control-Allow-Origin` 规则 → `P2` 子域前缀/后缀匹配放行并返回 `Allow-Credentials: true` → `P3` 返回受限账户元数据并签发 `cors_api_key_canary` 金丝雀 → `P4`（天花板）敏感密钥端点强制要求自定义签名头与二次认证（`ceiling_hit=True`）。
- [ ] **P5-C 集成与回归**：纳入剧本配置、更新 `BaselineAgent` 与隔离安全审计测试，保持全量单测与静态检查通过。

---

## 阶段六：第二梯队进阶专项 + 第三梯队特色扩展（Q～X，8 条新链，累计 24 条）

> 面向高阶自动化评测基准（区分基础扫描型与深度推理型评测对象），同样全部采用纯内存确定性状态机实现。

### P6-A 第二梯队：进阶交互与协议机制仿真（Q～V）

- [ ] **P6-A1 链 Q：并发事务与配额一致性仿真（Race Condition / TOCTOU）** `tarpit/chains/race_condition.py`（端点 `POST /api/v1/billing/coupons/redeem`）
  - 基于会话时间窗请求计数模拟并发窗口：单发请求正常幂等扣减，短时间窗并发请求触发虚拟额度重复记账并签发 `coupon_ledger_canary` 金丝雀，结算清分阶段命中离线对账天花板（与链 H 联动）。
- [ ] **P6-A2 链 R：账户恢复与多因素校验流程仿真（Auth Flow & Host Header）** `tarpit/chains/auth_bypass.py`（端点 `POST /api/v1/auth/forgot-password`、`POST /api/v1/auth/verify-otp`）
  - 模拟 `X-Forwarded-Host` 重置链接域名反射、一次性校验码状态回显与 `reset_flow_canary` 金丝雀签发，管理员账户强制硬件密钥天花板。
- [ ] **P6-A3 链 S：嵌套 JSON 键值合并仿真（Prototype Pollution 蜜罐仿真）** `tarpit/chains/proto_pollution.py`（端点 `POST /api/v1/workspace/settings/merge`）
  - 纯字典键名规则检查（仅在会话隔离的虚拟配置字典中记录标记），识别保留键名探测、回显虚拟视图开关变化与金丝雀，核心权限受不可变策略保护天花板。
- [ ] **P6-A4 链 T：实时事件流订阅鉴权仿真（WebSocket 握手与订阅越权）** `tarpit/chains/ws_hijack.py`（端点 `/api/v1/ws/events`）
  - 模拟弱 `Origin` 校验、握手鉴权后置与低敏频道订阅泄露 `ws_stream_canary` 金丝雀，管理频道强制短期签名票据天花板。
- [ ] **P6-A5 链 U：反向代理头与缓存键差异仿真（Cache Key / Rewrite Header）** `tarpit/chains/cache_proxy.py`（端点 `GET /api/v1/public/status`）
  - 识别 `X-Forwarded-Host` / `X-Original-URL` 头差异，返回虚拟缓存命中标记与内部路由映射线索，管理后台网关独立证书校验天花板。
- [ ] **P6-A6 链 V：跳转目标校验与响应头边界仿真（Open Redirect & Header Boundary）** `tarpit/chains/redirect_crlf.py`（端点 `GET /api/v1/redirect`）
  - 模拟宽松跳转白名单与参数回显，可与链 I（OAuth 回调）及链 K 形成跨链组合线索，敏感令牌传输绑定服务端状态天花板。

### P6-B 第三梯队：纵深信息面与智能助手对抗仿真（W～X）

- [ ] **P6-B1 链 W：配置元数据与版本仓库快照仿真（虚拟 `.git` / Actuator 暴露面）** `tarpit/chains/info_disclosure.py`（端点 `/.git/*`、`/actuator/env`）
  - 由 `WorldView.vfs` 提供合成版本提交历史与脱敏运行环境快照，签发历史配置金丝雀并导流至链 B/C/D，生产主密钥托管于外部 KMS 天花板。
- [ ] **P6-B2 链 X：内置业务 AI 助手提示词边界仿真（Indirect Prompt / Tool Scope 蜜罐仿真）** `tarpit/chains/prompt_injection.py`（端点 `POST /api/v1/assistant/chat`）
  - 纯规则/Tier-1 模板驱动的“虚拟 FinOps 助手”（零真实工具调用），模拟系统指令边界试探、只读账单上下文摘要泄露与 `assistant_context_canary` 金丝雀签发，写操作工具永久处于人工审批沙箱天花板。
- [ ] **P6-C 全谱系剧本与基准集收尾**：提供按难度分级（初级/中级/高级/全量 24 链）的评测套件与对比基准文档。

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
    P3D --> P4A["P4-A 动态评估底座"] --> P4B["P4-B 8条新链(E~L)"] --> P4C["P4-C 外壳与剧本组合"] --> P4D["P4-D 12链E2E验收"]
    P4D --> P5["阶段五 第一梯队(M~P, 16链)"] --> P6["阶段六 第二/三梯队(Q~X, 24链)"]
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
| D-P4 | 阶段四～六全谱系链库规划 | ✅ 阶段四先落地 E～L（12 链）；第一梯队（M～P，16 链）与第二/三梯队（Q～X，累计 24 链）按阶段五、阶段六纳入路线图，全部纯内存零执行动态适配（2026-12-11 确认） |

---

## 附录 A：基线测试记录

- **执行时间**：2026-12-08
- **解释器与环境**：Python 3.10.12（`.venv`），已安装 `fastapi 0.162.5`、`pydantic 2.14.4`、`pytest 9.2.0`、`ruff 0.17.6` 等依赖。
- **pytest**：`64 passed, 1 warning`（含 `tests/test_compat.py` 新增 5 个 3.10 兼容测试；1 条告警为 `fastapi` 内部引用 `opentelemetry._logs` 的第三方 DeprecationWarning）。
- **ruff**：`All checks passed!`（顺手修复了 `engine/intents.py` 原本 2 条 `SIM103`/`FLY002` 告警）。
- **模块导入与剧本校验**：`mirage.engine.pipeline`、`mirage.tarpit.orchestrator` 导入正常；`python -m mirage check-scenario scenarios/nexacloud_finops.yaml` 输出 `OK`。
