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
├── scenarios/                    # YAML 驱动的诱捕剧本与虚拟世界模板（待实现）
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
- [ ] **阶段二编码（进行中）**：L4 混合响应引擎与 L3 多阶段编排层
  - **已完成模块**：
    - `storage/repos.py`：新增 `ChainProgressRepo` 与 `LLMCacheRepo`。
    - `engine/`（L4 已全部完成）：意图分类器（`intents.py`）、沙箱模板渲染（`tier1_templates.py`）、内存仿真服务响应器（`tier2_sim.py`）、受限外联白名单与预算控制的轻量 LLM 兜底（`tier3_llm.py`）、二级缓存（`cache.py`）、一致性守卫（`consistency.py`）及响应管线（`pipeline.py`）。
    - `tarpit/`（骨架已完成）：跨链线索图（`clue_graph.py`）、自适应阻力控制器（`friction.py`）、通用链抽象基类（`chains/base.py`）与编排器（`orchestrator.py`）。
  - **待完成工作**：
    1. 实现 `src/mirage/tarpit/chains/` 下 4 个状态机处理模块（对应文档 §6.3 中的链 A / B / C / D），并注册到编排器。
    2. 在 `src/mirage/runtime.py` 与 `src/mirage/gateway/service.py` 中接入 `ResponseEngine` 与 `TarpitOrchestrator`（含意图入库、FSM 联动、自适应延迟、Tier 3 兜底与优雅停机关闭 LLM 客户端）。
    3. 更新 `tests/test_isolation.py` 中关于 `httpx` 的静态检查（仅允许 `engine/tier3_llm.py` 引用），并补充 L3/L4 单元测试与多阶段端到端联调测试。
- [ ] **阶段三编码（待开始）**：L5 遥测画像与蓝队控制台
  1. 完成 `telemetry/profiler.py`（会话行为画像）、`telemetry/scoring.py`（驻留时间、步数、成本比、覆盖率等量化指标）与 `telemetry/replay.py`（JSONL 回放导出）。
  2. 完善独立监控端口（`:9090`）的 `dashboard/`（Bearer 鉴权、REST 查询接口、WebSocket 实时事件流与可视化前端页面）。
  3. 按需支持 `proxy` 分流模式，并结合自动化评估智能体进行端到端压测与参数调优。

## 迁移与交接说明

1. **环境恢复**：Python >= 3.10（3.10 兼容由 `mirage.core.compat` 提供，新代码请从该模块导入 `StrEnum` / `UTC`），在项目根目录安装依赖 `pip install -e ".[dev]"`，默认配置文件参考 `.env.example`，默认场景定义位于 `scenarios/nexacloud_finops.yaml`。
2. **当前代码状态**：阶段一代码及单元测试可独立运行；阶段二新增的 `engine/` 与 `tarpit/` 核心文件已写入但尚未挂载至 `runtime.py` 和 `gateway/service.py`，因此不会破坏现有接口行为。
3. **继续开发入口**：优先对照 `docs/ARCHITECTURE_DESIGN.md` 第 6、7 节，从实现 `src/mirage/tarpit/chains/` 四个子状态机并完成 `runtime.py` / `gateway/service.py` 集成开始，随后运行 `pytest` 与 `ruff check`。
