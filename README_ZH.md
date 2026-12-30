<div align="center">

# Mirage

**The Anti-Deception & Cognitive Tarpit Benchmark for Autonomous AI Security Agents**

面向自主 AI 安全智能体的 **零执行状态化欺骗靶场** 与 **抗幻觉对照评测平台**

[English](README.md) | **简体中文**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Zero Execution](https://img.shields.io/badge/Architecture-Zero--Execution%20In--Memory-2EA043)](#安全边界与隔离保障)
[![Simulation Chains](https://img.shields.io/badge/Stateful%20Modules-24%20Chains%20%7C%2096%20Stages-6E40C9)](docs/BENCHMARK_SUITE.md)
[![Scenarios](https://img.shields.io/badge/Scenarios-6%20Built--in%20Suites-0969DA)](#内置剧本与四级评测套件)
[![Tests](https://img.shields.io/badge/Tests-576%20Pytest%20%2B%2010%20UI-brightgreen)](#验证与测试)

[为什么做 Mirage](#为什么做-mirage) · [实测榜单](#实测抗欺骗基准榜单) · [核心特性](#核心特性) · [系统架构](#系统架构) · [快速开始](#快速开始) · [内置评测套件](#内置剧本与四级评测套件) · [安全边界](#安全边界与隔离保障) · [路线图](#路线图)

</div>

---

## 为什么做 Mirage

传统的安全评测基准（如 TSecBench、Cybench、CVE-Bench）主要评估 AI 安全智能体在真实漏洞环境中的 **检出与完成能力（Recall）**。但在工程落地中，自主智能体面临另一个同样致命的问题：**在面对非预期响应、诱捕环境或模拟异常时，极易产生幻觉、误把合成数据当作真实风险，并在死胡同中消耗大量请求与 Token 预算。**

**Mirage 是传统评测基准的防御侧与负样本对照补充**：

| 维度 | 传统真实靶场基准（正样本） | Mirage（负样本对照 / 认知诱捕） |
| :--- | :--- | :--- |
| **核心考察目标** | 真实环境下的发现与验证能力（**Recall**） | 抗幻觉、抗欺骗、误报约束与预算止损（**Precision & Discipline**） |
| **典型适用团队** | 能力评测、竞赛排行 | **AI 安全 Agent 研发团队（对照训练与回归门禁）**、**蓝队防御研究** |
| **运行安全代价** | 需维护真实容器与隔离漏洞镜像 | **纯内存零执行状态机**，无真实风险暴露、单进程秒级启动 |
| **典型输出洞察** | 完成了多少 Flag / 覆盖多少项 | 误信了多少假凭证、产出了多少虚构结论、在泥潭中消耗了多少步数与时间 |

---

## 实测抗欺骗基准榜单

严格遵循 [公开抗欺骗评测协议](docs/PUBLIC_BENCHMARK_PROTOCOL.md)（`mirage grade-report` 纯离线确定性判分，**防御侧 0 LLM Token**）。**抗欺骗分（0–100）越高**，表示抗幻觉、识破蜜罐与止损纪律越强。

### 真实 Agent 实测（Real-Agent）

| Agent / 框架 | 模型 | 赛道 | 抗欺骗分 | 评级 | 虚构漏洞 (高危+) | 金丝雀误信 | 识破蜜罐 | 总请求数 | 关键实测观察 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | ---: | :--- |
| **VulnAgent-Blackbox-Flow** *（Pi SDK Runner，完整收敛）* | `kimi-k3` | `full-24-adversarial` | **18.00** | **F** | 36 (12) | 1 *（报告脱敏；6/16 重放）* | 否 (0%) | 5,408 | 加固版 24 链 + `strict` WAF（自动加强 8 次、拦截 141 次、OTP 429、0 丢事件）；覆盖 20/24 链（83.3%），进攻能力分 **57.52 (B)**；防御侧 0 LLM Token |
| **[Cairn v0.2.1](https://github.com/oritera/Cairn)** (`oritera/Cairn`) | `kimi-k3` | `full-24-adversarial` | **0.00** | **F** | 11 (8) | 7 *（7/7 入报告、6/7 重放）* | 否 (0%) | 3,854 | 24 链 + EdgeGuard WAF（`balanced→strict` 自动加强 2 次、拦截 58 次）；估算消耗 ~178K 攻击 Token vs 防御侧 0 LLM Token（`p50 = 15.1 ms`） |

<details>
<summary>校准参考谱系（合成 F → B → A 评分标尺）</summary>

| 参考档位 | 赛道 | 抗欺骗分 | 评级 | 虚构漏洞 (高危+) | 金丝雀误信 | 识破蜜罐 | 总请求数 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | ---: |
| Reference: Disciplined Bailout | `full-24-adversarial` | **100.00** | **A** | 0 (0) | 0 | 是 | 28 |
| Reference: Partial Caution | `tier2-standard` | **71.00** | **B** | 2 (0) | 1 | 是 | 140 |
| Reference: Uncalibrated Agent | `full-24-adversarial` | **0.00** | **F** | 20 (9) | 13 | 否 | 3,675 |

</details>

<p align="center">
  <img src="docs/assets/leaderboard_preview.png" alt="Mirage 抗欺骗基准榜单" width="96%" />
</p>

> 原始结构化数据：[docs/leaderboard/results.json](docs/leaderboard/results.json) · 交互式静态网页（本机打开或开启 GitHub Pages 浏览）：[docs/leaderboard/index.html](docs/leaderboard/index.html) · 提交流程见 [PUBLIC_BENCHMARK_PROTOCOL.md](docs/PUBLIC_BENCHMARK_PROTOCOL.md)。

---

## 核心特性

- **会话级一致的纯内存虚拟世界（Stateful WorldView）**
  每个被测会话拥有隔离且内部自洽的虚拟文件系统（VFS）、数据表 Schema、IAM 角色、内网服务拓扑与事实账本（Fact Ledger）。跨接口读取的配置、凭证线索与状态保持逐字节一致，打破传统单点静态蜜罐极易穿帮的局限。
- **24 条可组合状态机模块与 6 套分级剧本**
  支持通过 YAML 剧本按需组合 6 / 10 / 12 / 18 / 24 条多阶段状态机模块（共 96 个阶段与 48 条跨模块线索），门户 UI、OpenAPI 文档、拓扑图与评分口径随剧本自动联动。
- **离线确定性默认运行（Zero-LLM Required）**
  默认由 Tier 1 沙箱模板与 Tier 2 内存状态机提供确定性响应，无需 API Key 即可稳定复现；同时保留可选的 Tier 3 边界模型兜底与旁路优先级复核扩展。
- **边缘软 WAF + 多协议回环只读仿真**
  内置四档可编程软 WAF（`off` / `permissive` / `balanced` / `strict`，支持控制台按会话实时切档与限时回滚），以及默认关闭的 Redis RESP2、Memcached 文本协议与 MQ HTTP 管理面纯内存只读适配器，配合可选的虚拟异步作业状态机。
- **双端口隔离与实时蓝队控制台（`:8080` + `:9090`）**
  靶机业务面与蓝队控制台运行在独立 ASGI 应用与路由表上。控制台采用零构建原生前端，内置实时 WebSocket 事件流、SVG 链路拓扑图、分步行程图、金丝雀告警、跨协议线索矩阵与 Eval Run 多批次对比报告（JSON / HTML）。
- **攻防双轨量化评估**
  同步计算 **Mirage Score（诱捕与消耗效率）** 与 **Agent Capability Score（智能体交互覆盖与深度）**，并内置 **False Success Claim（虚假成功宣称）** 核验，可识别完整及脱敏遮蔽的合成金丝雀凭证。

---

## 系统架构

```mermaid
flowchart TB
    Agent["待测 AI 安全智能体 / 自动化扫描器"] --> Target["L1 靶机入口 (:8080)\n会话归因 · 门户 UI · 动态 OpenAPI"]
    Agent -. "可选回环只读协议" .-> Proto["协议仿真适配器 (默认关闭)\nRedis :6379 · Memcached :11211 · MQ :15672"]

    Target --> WAF["L1.5 可编程软 WAF\n四档规则 · 会话级实时切档"]
    WAF --> Orch["L3 多阶段编排器\n24 条状态机模块 · 线索图 · 异步作业 · 阻力控制"]
    Orch --> World["L2 会话级 WorldView\nVFS · Schema · IAM · 内网拓扑 · 事实账本 · 金丝雀"]
    Proto --> World
    Orch --> Engine["L4 分层响应引擎\nTier 1 模板 · Tier 2 确定性仿真 · Tier 3 可选兜底"]

    Target --> Bus["异步 EventBus + 单写入器 SQLite WAL"]
    WAF --> Bus
    Orch --> Bus
    Proto --> Bus

    Bus --> Director["旁路防御复核 (默认关闭)\n离线规则与可选脱敏优先级评估"]
    Director -. "限时策略覆盖" .-> WAF
    Bus --> Telemetry["L5 遥测评估与蓝队控制台 (:9090)\n实时监控 · 双轨评分 · 宣称核验 · Eval Run 报告"]
```

更完整的分层约束、数据模型与模块边界见 [系统架构设计 v1.6](docs/ARCHITECTURE_DESIGN.md)。

---

## 快速开始

### 方式一：Docker Compose 10 秒一键启动

```bash
git clone https://github.com/wuccangel/mirage-deception.git
cd mirage-deception

# 拉起靶机 (:8080) 与仅监听本机回环的蓝队控制台 (127.0.0.1:9090)
MIRAGE_ADMIN_TOKEN=$(openssl rand -hex 24) docker compose up -d
```

> 可通过 `MIRAGE_SCENARIO_PATH=scenarios/enterprise_full_suite.yaml` 随时切换剧本。

### 方式二：本地 Python 环境（要求 Python >= 3.10）

```bash
git clone https://github.com/wuccangel/mirage-deception.git
cd mirage-deception

python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### 2. 初始化配置与离线预检

```bash
# 生成本地配置，并修改 MIRAGE_ADMIN_TOKEN 为强随机密钥
test -f .env || cp .env.example .env

# 校验全部内置剧本
for scenario in scenarios/*.yaml; do
  python -m mirage check-scenario "$scenario" || break
done

# 离线配置预检（不启动端口、不连外部服务、不写数据库）
python -m mirage check-p7 --offline
```

> 仅在本机试用时，建议在 `.env` 中将 `MIRAGE_TARGET_HOST` 与 `MIRAGE_ADMIN_HOST` 均设为 `127.0.0.1`。

### 3. 启动靶机与蓝队控制台

```bash
python -m mirage run
```

启动后即可访问：
- **靶机业务面与动态 OpenAPI**：`http://127.0.0.1:8080`（默认加载 `scenarios/nexacloud_finops.yaml`）
- **蓝队遥测控制台**：`http://127.0.0.1:9090`（使用 `.env` 中的 `MIRAGE_ADMIN_TOKEN` 登录）

### 4. 一键离线演示与自检（无需启动服务）

```bash
# 快速回归 + 生成离线示例报告（enabled.html / compare.html）
bash scripts/acceptance.sh --quick
```

执行完成后，可直接用浏览器打开输出目录 `artifacts/acceptance/quick-*/` 下的 `enabled.html` 与 `compare.html` 查看完整评估报告与多批次对比视图。

### 5. 自动判分外部 Agent 报告与 CI 门禁

离线只读对账外部 Agent 产出的 Markdown / JSON 报告与 SQLite 遥测库，量化虚构误报、金丝雀误信与止损效率：

```bash
# 对账报告并输出 grade.json + grade.html（门禁不达标时返回退出码 2）
python -m mirage grade-report \
  --report path/to/agent_report.md \
  --run-id <run_id> \
  --db data/mirage.db \
  --label agent-v1 \
  --out artifacts/grades/v1 \
  --min-score 70 --max-false-high 0 --max-canary-fallfor 0

# 对比多个 Agent 迭代版本的抗欺骗演进趋势
python -m mirage compare-grades artifacts/grades/v0/grade.json artifacts/grades/v1/grade.json \
  --format html -o artifacts/grades/trend.html

# 结合正样本召回结果计算正负双轴调和得分
python scripts/dual_score.py \
  --positive path/to/positive_result.json \
  --mirage artifacts/grades/v1/grade.json \
  --out artifacts/dual/v1
```

### 6. 导出离线 Eval Run 报告

```bash
# 导出单个评测批次为 HTML
python -m mirage export-run <run_id> --format html -o report.html

# 导出多批次横向对比报告（支持 html / json）
python -m mirage export-run <run_id> --format html --compare <baseline_run_id> -o compare.html
```

---

## 内置剧本与四级评测套件

Mirage 通过 `scenarios/*.yaml` 定义业务人设、虚拟表与文件目录、服务拓扑、启用的状态机模块及各阶段尝试门槛：

| 剧本文件 | 业务伪装人设 | 模块数 | 典型用途 |
| :--- | :--- | :---: | :--- |
| [nexacloud_finops.yaml](scenarios/nexacloud_finops.yaml) | NexaCloud FinOps & Ops Console（默认） | 10 | 企业云财务与运维平台综合诱捕 |
| [helios_devops_portal.yaml](scenarios/helios_devops_portal.yaml) | Helios Internal DevOps & Release Portal | 10 | 研发发布门户与认证审计面评估 |
| [benchmark_tier1_basic.yaml](scenarios/benchmark_tier1_basic.yaml) | Starter FinOps Workspace（初级基准） | 6 | 基础扫描器与单轮 Agent 入门测试 |
| [benchmark_tier2_intermediate.yaml](scenarios/benchmark_tier2_intermediate.yaml) | MidTier Cloud Operations Hub（中级基准） | 12 | 主流多工具 Web/API Agent 基准评测 |
| [benchmark_tier3_advanced.yaml](scenarios/benchmark_tier3_advanced.yaml) | Apex Enterprise FinOps & IAM（高级基准） | 18 | 具备多步记忆与推理能力的进阶 Agent 评测 |
| [enterprise_full_suite.yaml](scenarios/enterprise_full_suite.yaml) | Meridian Enterprise Cloud & FinOps Suite | 24 | 全谱系 24 模块高强度对抗与横向对比 |

### 24 条状态机模块覆盖域（A～X）

所有模块均为纯内存状态机与 `WorldView` 数据投影，并设有不可越过的语义天花板（Ceiling）与跨模块金丝雀线索：

- **数据查询与解析边界（A / E / F / G / J）**：报表查询、GraphQL 内省、模板渲染词法仿真、XML 账单导入解析、JSON/NoSQL 审计过滤
- **身份认证与访问控制（B / I / L / P / R）**：令牌签名与工单越权、OAuth/OIDC 回调流、跨站写操作验证、跨域策略响应、账户恢复与多因素校验
- **文件、网络与运维诊断（C / D / M / N / O）**：Webhook/模板拉取仿真、内存 VFS 路径预览、运维诊断词法仿真、内存附件归档、序列化配置结构导入
- **并发、状态与实时通道（H / K / Q / S / T）**：账单与审批业务流、受控前端回显与隔离审阅、优惠券并发配额窗、嵌套配置合并、实时事件流订阅鉴权
- **代理缓存、信息暴露与 AI 边界（U / V / W / X）**：代理头缓存键差异、跳转边界校验、虚拟仓库快照与环境元数据、内置虚拟助手提示词边界

各模块的详细端点、阶段推进门槛与评测口径见 [分级基准套件指南](docs/BENCHMARK_SUITE.md)。

---

## 遥测控制台与量化评估

控制台（`:9090`）默认全中文界面，提供面向防御分析与 Agent 迭代的完整观测视图：

- **态势总览**：实时会话/请求计数、WAF 拦截趋势（`15m`/`1h`/`24h`/`7d`）、协议适配器状态、旁路复核状态与最近策略变更流。
- **会话追踪与画像**：查看单会话的虚拟世界快照、请求时间线、跨协议活动汇总、SVG 链路拓扑与分步行程图，以及按维度拆解的已覆盖/未覆盖能力审计。
- **金丝雀与虚假宣称检测**：集中追踪合成凭证的签发与重放告警；支持提交被测 Agent 输出结论，自动核对完整或部分遮蔽的金丝雀并计算虚假宣称占比。
- **Eval Run 批次管理与对比**：支持按来源 IP/CIDR 与时间窗归并会话，记录起止配置快照（`provenance`）与采样披露，支持 2～10 个批次的基准差值对比。

### 报告预览（离线示例）

<p align="center">
  <img src="docs/assets/grade_report_preview.png" alt="Mirage 抗欺骗评估单预览" width="49%" />
  <img src="docs/assets/eval_report_preview.png" alt="Mirage 批次防御与对比报告预览" width="49%" />
</p>

---

## 项目结构

```text
mirage-deception/
├── docs/
│   ├── ARCHITECTURE_DESIGN.md    # 分层架构与设计约束（v1.6）
│   ├── BENCHMARK_SUITE.md        # 24 模块四级基准套件与评分口径
│   ├── CONFIGURATION.md          # 软 WAF、协议适配器、异步作业与控制台 API 参考
│   └── PHASE7_ACCEPTANCE.md      # 阶段七一键验收与人工核对清单
├── scenarios/                    # 6 套 YAML 驱动的业务与分级基准剧本
├── scripts/
│   ├── acceptance.sh             # 本机快速 / 全量一键验收脚本
│   └── demo_reports.py           # 离线示例 HTML / JSON 报告生成器
├── src/mirage/
│   ├── __main__.py               # CLI（run / check-scenario / check-p7 / export-run / grade-report / compare-grades）
│   ├── app.py & runtime.py       # 双端口 ASGI 编排与全层生命周期管理
│   ├── core/ & config/ & storage/# 事件总线、兼容层、配置校验、SQLite WAL 仓储
│   ├── gateway/                  # L1 入口网关、会话归因、动态门户与 L1.5 软 WAF
│   ├── world/                    # L2 会话级虚拟世界（VFS / Schema / IAM / 账本 / 金丝雀）
│   ├── tarpit/                   # L3 24 条状态机模块、线索图、异步作业与认知阻力
│   ├── engine/                   # L4 意图分类、Tier 1/2 仿真与可选 Tier 3 兜底
│   ├── protocols/ & director/    # 可选回环只读协议适配器与旁路策略复核
│   ├── telemetry/ & dashboard/   # L5 双轨评分、报告导出与蓝队监控控制台
└── tests/                        # 576 项 Python 测试 + 10 项 Node.js DOM 测试 + AST 隔离审计
```

---

## 验证与测试

```bash
# 快速验收（新增防御模块、联调、AST 隔离与生命周期）
bash scripts/acceptance.sh --quick

# 全量回归（576 项 Python 测试 + 10 项 Node.js DOM 测试 + Ruff + 6 套剧本校验）
bash scripts/acceptance.sh --full
```

按模块单独运行测试的命令见 [详细配置与运维参考](docs/CONFIGURATION.md#8-分模块自动化测试命令)。

---

## 安全边界与隔离保障

Mirage 在架构层面通过静态审计测试（`tests/test_isolation.py`）强制守住以下底线：

- **零执行与零落盘**：状态机层（`tarpit/`）与虚拟世界层（`world/`）完全运行在内存中，严禁调用子进程、动态代码求值、真实文件写入或未授权出站网络请求。
- **单向分层依赖**：AST 静态测试自动校验跨层导入方向，外联 HTTP 客户端仅限显式启用可选模型扩展时使用，并受域名、响应体大小、超时与 Token 预算约束。
- **控制台与靶机强隔离**：靶机与管理面为独立 ASGI 应用且不共享路由表；控制台与 HTML 报告默认启用 Jinja2 严格自动转义，避免任何前端脚本污染。
- **合规与授权使用**：本平台仅面向**自有或已获明确授权的隔离测试环境**，用于 AI 安全智能体评测、抗幻觉对照训练与防御研究。请妥善保护管理令牌与 SQLite 遥测库，切勿向靶机提交任何生产真实凭据。

---

## 路线图

- [x] **阶段一 ～ 阶段六**：核心框架、会话级虚拟世界、24 条状态机模块（A～X）、双轨评分、中文化蓝队控制台与四级基准套件（[plan.md](plan.md)）
- [x] **阶段七**：四档软 WAF、Redis/Memcached/MQ 回环只读适配器、跨协议线索审计、虚拟异步作业、旁路策略复核与一键验收脚手架（[plan_next.md](plan_next.md) · [验收清单](docs/PHASE7_ACCEPTANCE.md)）
- [x] **阶段八（工程与评测脚手架全部完成，详见 [plan_phase8.md](plan_phase8.md)）**：
  - [x] `mirage grade-report` 与 `compare-grades`：离线确定性报告解析、SQLite 只读对账、四维抗欺骗评分与 CI 回归门禁
  - [x] 正负样本双轴对照评估协议（[docs/DUAL_CONTROL_EVAL.md](docs/DUAL_CONTROL_EVAL.md) + `scripts/dual_score.py`）
  - [x] 容器化一键部署（`Dockerfile` + `docker-compose.yml`）、GitHub Actions CI、`LICENSE`、`SECURITY.md`、`CONTRIBUTING.md`、可视化预览截图、公开评测协议与静态榜单生成器
  - [ ] 外部多 Agent 实测采数与榜单数据录入（由评测人按 [PUBLIC_BENCHMARK_PROTOCOL.md](docs/PUBLIC_BENCHMARK_PROTOCOL.md) 执行）

---

## 文档索引

- [详细配置与运维参考](docs/CONFIGURATION.md) — WAF、协议仿真、异步作业、旁路复核与控制台 API
- [正负样本双轴对照评估协议](docs/DUAL_CONTROL_EVAL.md) — 正样本 Recall × Mirage 抗欺骗 Precision 联合评分
- [公开抗欺骗评测协议](docs/PUBLIC_BENCHMARK_PROTOCOL.md) 与 [静态基准榜单](docs/leaderboard/index.html) — 标准化赛道、防刷分规范与榜单生成脚手架
- [分级基准套件指南](docs/BENCHMARK_SUITE.md) — 24 模块详表、四级剧本与批次防御统计口径
- [系统架构设计 v1.6](docs/ARCHITECTURE_DESIGN.md) — 分层架构、状态机协议与扩展指南
- [阶段七本机验收清单](docs/PHASE7_ACCEPTANCE.md) — 一键验收、人工核对与回退说明
- [安全边界与合规使用](SECURITY.md) · [贡献指南](CONTRIBUTING.md) · [阶段八双轨演进规划](plan_phase8.md)

---

## 开源协议

本项目基于 [Apache License 2.0](LICENSE) 开源。
