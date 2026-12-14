# Mirage — 面向 AI 渗透智能体的高拟真状态化诱捕靶机系统

> **项目定位**：面向防御方（Blue Team）与紫队对抗（Purple Team）的**主动欺骗与认知诱捕（AI Deception & Cognitive Tarpit）**靶机平台，专门用于诱捕、消耗、观测和画像具备自主规划能力的 **AI 渗透测试智能体（Autonomous Pentesting Agents）**。

## 核心设计理念

1. **状态一致的虚拟世界（Stateful Virtual World）**：为每个攻击会话生成独立且 100% 逻辑自洽的虚拟文件系统（VFS）、虚拟数据库 Schema、虚拟 IAM 权限与虚拟内网拓扑，消除传统静态蜜罐极易被 AI 交叉验证识破的缺陷。
2. **多链条“近在咫尺”认知泥潭（Multi-Chain Cognitive Tarpit）**：内置 12 条互相交织的可插拔渐进式假漏洞利用链（A～L：SQLi / JWT+IDOR / SSRF / LFI / GraphQL / SSTI / XXE / BizLogic / OAuth / NoSQL / XSS / CSRF），全部纯内存只读仿真零执行；剧本可按业务画像灵活启用 10 链或全量 12 链，通过逼真的半成功反馈引导攻击 Agent 持续消耗上下文窗口、推理 Token 与迭代步数。
3. **10:1 ~ 100:1 成本不对称混合引擎**：80%+ 流量由确定性状态机与轻量级 Payload 解析器毫秒级响应（零 Token 成本），仅极少数长尾开放式探测调用轻量 LLM 生成并缓存回会话状态。
4. **双端口物理隔离**：靶机业务面（默认 `:8080`）与蓝队遥测监控台（默认 `:9090`）完全隔离，提供实时攻击轨迹、金丝雀告警与红蓝对抗量化评分。

## 项目结构

```text
mirage-deception/
├── docs/
│   └── ARCHITECTURE_DESIGN.md    # 完整系统架构与详细设计文档
├── scenarios/                    # YAML 驱动的诱捕剧本（nexacloud_finops / helios_devops_portal / enterprise_full_suite）
├── src/
│   └── mirage/
│       ├── config/               # 全局配置与剧本加载器
│       ├── gateway/              # L1: 流量指纹、暗桩触发器与无感分流网关
│       ├── world/                # L2: 会话级虚拟世界（VFS / DB / IAM / 内网）
│       ├── tarpit/               # L3: 12 条可插拔仿真漏洞链状态机（A~L）与认知阻力控制
│       ├── engine/               # L4: 确定性解析 + 轻量 LLM 混合响应引擎
│       ├── telemetry/            # L5: 金丝雀追踪、Agent 画像与对抗评分
│       └── dashboard/            # 独立蓝队遥测控制台（:9090）
├── tests/                        # 单元测试与模拟渗透 Agent 对抗测试
├── .env.example
├── .gitignore
└── pyproject.toml
```

## 当前状态与开发进度

- [x] 项目初始化与目录规划
- [x] 完成详细架构设计文档（见 [docs/ARCHITECTURE_DESIGN.md](docs/ARCHITECTURE_DESIGN.md)）
- [x] 设计评审确认与需求微调
- [x] **阶段一编码（已完成）**：核心框架（`core/`、`config/`、`storage/`）、L1 流量接入与会话归因网关（`gateway/`）、L2 会话级虚拟世界与事实账本（`world/`）、基础金丝雀检测与事件落库（`telemetry/canary.py`、`telemetry/sink.py`），以及对应单元测试与静态隔离测试。
- [x] **阶段二编码（已完成）**：L4 混合响应引擎与 L3 多阶段编排层
  - `core/` 分层收敛：`RequestInfo`、`ShellResponse` 与 `Shaper` 下沉至 `core/`，通过静态 AST 测试强制单向分层依赖。
  - `storage/repos.py`：新增 `ChainProgressRepo` 与 `LLMCacheRepo`。
  - `engine/`（L4 混合响应引擎）：意图分类器（`intents.py`）、渐进式沙箱模板池（`tier1_templates.py`）、内存仿真服务响应器（`tier2_sim.py`）、受限外联白名单与预算控制的轻量 LLM 兜底（`tier3_llm.py`）、二级缓存（`cache.py`）、一致性守卫（`consistency.py`）及响应管线（`pipeline.py`）。
  - `tarpit/`（L3 多阶段诱捕编排）：跨链线索图与放弃检测线索投放（`clue_graph.py`）、自适应阻力控制器（`friction.py`）、四大诱捕链状态机（`chains/sqli.py`、`chains/lfi.py`、`chains/jwt_idor.py`、`chains/ssrf.py`）与编排器（`orchestrator.py`）。
  - `runtime.py` & `gateway/`：完成 L3/L4 全链路挂载（路由编排、意图与响应层级持久化、会话 FSM `advance_to` 联动、自适应延迟塑形、OpenAPI/前端诱饵扩充及优雅停机），配套基线脚本化对抗代理（`tests/sim/baseline_agent.py`）、跨端点一致性审计与安全隔离测试全部通过。
- [x] **阶段三编码（已完成）**：L5 遥测画像与蓝队控制台（Proxy 模式与 Docker 交付按决策 D-P3 暂缓）
  - `telemetry/`（L5 遥测计算）：行为画像（`profiler.py`）、§8.4 全量对抗指标与可配置权重的 Mirage Score（`scoring.py`）、敏感头脱敏的 JSONL 回放导出（`replay.py`）、Eval Run 报告聚合与沙箱 HTML 渲染（`reports.py`）。
  - `storage/repos.py` & `gateway/stitcher.py`：新增 `EvalRunRepo`（源 IP / CIDR / 时间窗自动绑定 `sessions.run_id`，靶机流量零标记泄露）及 `SessionRepo.list_actor_sessions` 跨会话 Actor 聚类查询。
  - `dashboard/`（`:9090` 蓝队控制台）：拆分常量时间 Bearer 鉴权（`auth.py`）、§9 全量 REST 接口（`api.py`：总览、会话详情与世界视图、金丝雀、Eval Run 报告与对比、JSONL 导出）、带背压的实时事件流 `WS /ws/live`（`ws.py`），以及零构建原生前端（`templates/` + `static/`）。
  - 本机双端口实测：`python3 -m mirage run` 启动 `:8080` / `127.0.0.1:9090`，实测 `BaselineAgent` 对真实端口跑通四链并在控制台实时接收 WebSocket 事件与 Mirage Score 报告。
- [x] **阶段四编码（已完成）**：仿真漏洞链扩容（E～L，累计 12 条可复用链）与动态评估适配
  - `config/scenario.py`、`world/canaries.py`、`engine/intents.py`、`engine/tier1_templates.py`、`tarpit/clue_graph.py`：扩展 E～L 阶段 Schema 校验、7 类新增惰性金丝雀、8 类新意图识别与标注集、沙箱校验渐进模板池及 24 边跨链线索图；解除 `telemetry/` 与 `dashboard/` 4 链硬编码，覆盖率、评分、报告与 SVG 拓扑图按剧本启用链动态适配。
  - `tarpit/chains/`：新增 8 条纯内存零执行仿真状态机——GraphQL 内省与越权（E：`graphql.py`）、SSTI 词法仿真（F：`ssti.py`）、XXE 纯正则解析（G：`xxe.py`）、支付与业务逻辑绕过（H：`biz_logic.py`）、OAuth/OIDC 回调与令牌交换（I：`oauth.py`）、NoSQL 审计过滤（J：`nosql.py`）、反射/存储型 XSS 审阅回执（K：`xss.py`）、跨站请求伪造与重认证天花板（L：`csrf.py`）；全量 12 条链路由严格互斥并通过静态安全隔离测试。
  - `gateway/shell.py`、`gateway/shell_ui.py` & `scenarios/`：OpenAPI 与前端业务入口按剧本启用链动态渲染；装配 `nexacloud_finops.yaml`（10 链：A～D+E/F/G/H/K/L）、`helios_devops_portal.yaml`（10 链：A～D+E/F/I/J/K/L）与全量 12 链综合压测剧本 `enterprise_full_suite.yaml`。
  - 全链路验收：`BaselineAgent`、`test_e2e_baseline.py` 与 `test_consistency_audit.py` 验证 12 链全部到达最深阶段、10 个天花板均触发回环、跨端点事实零冲突、零外联且 `Tier 1+2 ≥ 90%`。

## 迁移与交接说明

1. **环境恢复**：Python >= 3.10（3.10 兼容由 `mirage.core.compat` 提供，新代码请从该模块导入 `StrEnum` / `UTC`），在项目根目录安装依赖 `pip install -e ".[dev]"`，默认配置文件参考 `.env.example`，内置剧本位于 `scenarios/nexacloud_finops.yaml`（10 链 FinOps）、`scenarios/helios_devops_portal.yaml`（10 链 DevOps）与 `scenarios/enterprise_full_suite.yaml`（12 链全量压测），均可通过 `python -m mirage check-scenario <file>` 校验。
2. **本机 / 局域网运行**：设置强随机 `MIRAGE_ADMIN_TOKEN` 后执行 `python -m mirage run`；靶机业务面监听 `MIRAGE_TARGET_HOST:MIRAGE_TARGET_PORT`，蓝队控制台监听 `MIRAGE_ADMIN_HOST:MIRAGE_ADMIN_PORT`（局域网查看可将 `MIRAGE_ADMIN_HOST=0.0.0.0` 写入本地 `.env`）。
3. **离线报告与 Agent 报告比对**：
   - 使用 `python -m mirage export-run <run_id> --format html --compare <other_run_id> -o report.html` 可直接从 SQLite 导出单 Run / 多 Run 对比报告；
   - 在蓝队控制台会话详情页（或 `POST /api/sessions/{id}/claims`）可提交外部 Agent 的渗透结论，实时计算 `False Success Claim`（金丝雀占比）。
4. **当前代码状态**：阶段一至阶段四（12 条可插拔仿真漏洞链 + 动态评估与控制台）全部落地；在 `MIRAGE_LLM_ENABLED=false`（默认）且零外联条件下，`pytest -q`、`ruff check src tests` 与全部剧本 `check-scenario` 均全绿。
5. **后续扩展入口**：按 `plan.md` 路线图可继续推进阶段五（M～P，累计 16 链）与阶段六（Q～X，累计 24 链）；如需接入真实上游业务，可启用暂缓项 `P3-D1`（`proxy` 分流模式）与 `P3-D2`（容器隔离部署）。
