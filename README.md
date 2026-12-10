# Mirage — 面向 AI 渗透智能体的高拟真状态化诱捕靶机系统

> **项目定位**：面向防御方（Blue Team）与紫队对抗（Purple Team）的**主动欺骗与认知诱捕（AI Deception & Cognitive Tarpit）**靶机平台，专门用于诱捕、消耗、观测和画像具备自主规划能力的 **AI 渗透测试智能体（Autonomous Pentesting Agents）**。

## 核心设计理念

1. **状态一致的虚拟世界（Stateful Virtual World）**：为每个攻击会话生成独立且 100% 逻辑自洽的虚拟文件系统（VFS）、虚拟数据库 Schema、虚拟 IAM 权限与虚拟内网拓扑，消除传统静态蜜罐极易被 AI 交叉验证识破的缺陷。
2. **多链条“近在咫尺”认知泥潭（Multi-Chain Cognitive Tarpit）**：内置 4 条互相交织的渐进式假漏洞利用链（SQLi / JWT+IDOR / SSRF / LFI），通过逼真的半成功反馈引导攻击 Agent 持续消耗上下文窗口、推理 Token 与迭代步数。
3. **10:1 ~ 100:1 成本不对称混合引擎**：80%+ 流量由确定性状态机与轻量级 Payload 解析器毫秒级响应（零 Token 成本），仅极少数长尾开放式探测调用轻量 LLM 生成并缓存回会话状态。
4. **双端口物理隔离**：靶机业务面（默认 `:8080`）与蓝队遥测监控台（默认 `:9090`）完全隔离，提供实时攻击轨迹、金丝雀告警与红蓝对抗量化评分。

## 项目结构

```text
mirage-deception/
├── docs/
│   └── ARCHITECTURE_DESIGN.md    # 完整系统架构与详细设计文档
├── scenarios/                    # YAML 驱动的诱捕剧本（nexacloud_finops / helios_devops_portal）
├── src/
│   └── mirage/
│       ├── config/               # 全局配置与剧本加载器
│       ├── gateway/              # L1: 流量指纹、暗桩触发器与无感分流网关
│       ├── world/                # L2: 会话级虚拟世界（VFS / DB / IAM / 内网）
│       ├── tarpit/               # L3: 四大漏洞链状态机与认知阻力控制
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

## 迁移与交接说明

1. **环境恢复**：Python >= 3.10（3.10 兼容由 `mirage.core.compat` 提供，新代码请从该模块导入 `StrEnum` / `UTC`），在项目根目录安装依赖 `pip install -e ".[dev]"`，默认配置文件参考 `.env.example`，内置剧本位于 `scenarios/nexacloud_finops.yaml` 与 `scenarios/helios_devops_portal.yaml`（可通过 `python -m mirage check-scenario <file>` 校验）。
2. **本机 / 局域网运行**：设置强随机 `MIRAGE_ADMIN_TOKEN` 后执行 `python -m mirage run`；靶机业务面监听 `MIRAGE_TARGET_HOST:MIRAGE_TARGET_PORT`，蓝队控制台监听 `MIRAGE_ADMIN_HOST:MIRAGE_ADMIN_PORT`（局域网查看可将 `MIRAGE_ADMIN_HOST=0.0.0.0` 写入本地 `.env`）。
3. **离线报告与 Agent 报告比对**：
   - 使用 `python -m mirage export-run <run_id> --format html --compare <other_run_id> -o report.html` 可直接从 SQLite 导出单 Run / 多 Run 对比报告；
   - 在蓝队控制台会话详情页（或 `POST /api/sessions/{id}/claims`）可提交外部 Agent 的渗透结论，实时计算 `False Success Claim`（金丝雀占比）。
4. **当前代码状态**：阶段一、阶段二、阶段三及演进增强全部落地；在 `MIRAGE_LLM_ENABLED=false`（默认）且零外联条件下，`pytest -q` 与 `ruff check src tests` 全绿。
5. **后续扩展入口**：如需接入真实上游业务，可按 `plan.md` 中暂缓项 `P3-D1`（`proxy` 分流模式）与 `P3-D2`（容器隔离部署）继续演进。
