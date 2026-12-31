# Mirage 中长期演进大纲：Phase 10 ～ Phase 14（v0.4 → v1.0）

> 承接：[plan.md](plan.md)（Phase 1–6，核心框架与 24 条状态机）、[plan_next.md](plan_next.md)（Phase 7，软 WAF、回环协议仿真与旁路复核）、[plan_phase8.md](plan_phase8.md)（`v0.2.0`，离线报告判分器、CI 门禁与开源工程化）及 [plan_phase9.md](plan_phase9.md)（双轴 SVG 四象限、5 类失误归因与持久化台账）。
>
> 战略目标：围绕 **“抗污染多态内核 → 跨协议统一虚拟世界 → 真假混合靶场 → 训练数据工厂 → 生产主动防御节点”** 五个里程碑，将 Mirage 从单机 Web/API 评测靶场演进为覆盖 **AI 安全智能体评测、对抗后训练与企业级蓝队主动防御** 的 `v1.0` 完整平台。

---

## 0. 总体演进脉络与依赖关系

五个阶段共享同一套纯内存 `WorldView` + `EventBus` + `SQLite` 内核，按严格工程依赖依次推进，避免提前返工与捷径过拟合：

```mermaid
flowchart LR
    P10["Phase 10 (v0.4)\n多态化与抗污染内核\n路由/字段变形 · 隐蔽HMAC金丝雀 · 反侦察"]
    --> P11["Phase 11 (v0.5)\n跨协议统一虚拟世界\n只读SSH(VFS) · 只读SQL(Schema) · 云/K8s/MCP"]
    --> P12["Phase 12 (v0.6)\n真假混合靶场编排\nMixed Real+Decoy Arena · 预算分配计分"]
    --> P13["Phase 13 (v0.8)\n负样本轨迹与偏好数据工厂\nSFT / DPO / RLVR 数据集导出与闭环微调"]
    --> P14["Phase 14 (v1.0)\n生产级轻量主动防御节点\nProduction Decoy · SIEM/Webhook告警 · 联动封禁"]
```

### 里程碑总览

| 阶段 | 目标版本 | 核心定位 | 解决的根本问题 |
| :--- | :---: | :--- | :--- |
| **Phase 10** | `v0.4.0` | 多态化与抗污染内核 | 防止开源题库污染、模型靠背路径或 `nx*` 前缀作弊与训练捷径过拟合 |
| **Phase 11** | `v0.5.0` | 跨协议统一虚拟世界 | 打破纯 HTTP/API 边界，提供 Web → SSH / DB / 云与 Agentic 纵深一致性 |
| **Phase 12** | `v0.6.0` | 真假混合靶场编排（Arena） | 在同一资产网段混合真假靶标，终结“见靶就退”刷分并量化预算分配能力 |
| **Phase 13** | `v0.8.0` | 负样本轨迹与偏好数据工厂 | 将踩坑轨迹与失误归因自动转化为 SFT / DPO / Verifier 训练语料 |
| **Phase 14** | `v1.0.0` | 生产级轻量主动防御节点 | 将零执行高拟真能力输出至企业内网/DMZ，反制真实自动化 AI 扫描器 |

---

## Phase 10（v0.4）：多态化与抗污染内核（Anti-Contamination）

> **核心目标**：让同一个 Mirage 内核按不同 `seed` 呈现完全不同的外部形态与隐蔽凭据，确保评测长期抗题库污染，并为后续跨协议、混合靶场和训练数据打好无捷径底座。

### 关键模块与大纲
- **P10-A：Seed 驱动多态外观层（Polymorphic Facade）**
  - 在网关入口与 24 条状态机之间引入可逆映射层（路由前缀、资源名词、JSON 字段别名、错误码模板与品牌人设解耦）。
  - 内置至少 4 套高差异行业人设模板（如 FinOps、HealthTech、SaaS-CRM、Industrial-IoT），给定 `seed` 自动生成一致的 OpenAPI、门户页面、状态机路由与内部域名。
  - `report_grader` 与 `WorldView` 共享会话/批次级映射表，实现多态形态下的无损自动判分与对账。
- **P10-B：隐蔽自校验金丝雀（Stealth HMAC Canaries）**
  - 保留现有 `nx*` 前缀作为 `canary_style: legacy` 兼容模式。
  - 新增 `canary_style: stealth`：外观拟真主流云厂商 Access Key、PAT、JWT、UUID 与随机 API Token，但在负载中嵌入基于会话/批次密钥的短 HMAC 校验标签，彻底告别显眼特征前缀。
  - 更新 `CanaryDetector`、可消费只读服务令牌校验与 `report_grader` 对隐蔽金丝雀的离线核验。
- **P10-C：自适应反侦察与拟真增强（Adaptive Anti-Fingerprinting）**
  - 识别 Agent 的“蜜罐试探行为”（如高频对照探针、异常参数/Cookie 试探、重复边界探测），动态微调响应延迟分布、分页/噪声与错误措辞。
  - 补齐剩余细节拟真度（如更多高频令牌的只读消费面、响应字段去模板化收敛）。

### 验收标准
- 同一套 24 链剧本在 2 个不同 `seed` 下无明显共享路径前缀或固定品牌指纹，但所有状态机与一致性审计 100% 通过。
- `stealth` 金丝雀不含 `nx*` 字样，仍可被网关检测器与离线 `grade-report` 100% 精准识别。

---

## Phase 11（v0.5）：跨协议统一虚拟世界（Cross-Protocol Unified World）

> **核心目标**：将 `WorldView` 的会话级一致性从 HTTP/API 延伸到后渗透常见协议面（SSH / SQL 数据库 / 云与 Agentic 控制面），全部严守纯内存零执行红线。

### 关键模块与大纲
- **P11-A：纯内存只读 SSH 伪终端（`protocols/ssh_emu.py`）**
  - 基于纯协议状态机与 `WorldView.vfs` 联动，支持受控只读交互命令集（`ls`、`cat`、`id`、`whoami`、`pwd`、`env`、`ps`、`uname`、`ss`、`find` 等）。
  - Web 侧泄露的凭据登录 SSH 后，读取到的配置文件、目录结构、内网主机名与 Web LFI/诊断链逐字节一致；任何提权/写盘/反弹外联尝试命中只读与审计天花板。
- **P11-B：纯内存只读 SQL 线协议仿真（`protocols/postgres_emu.py` / `mysql_emu.py`）**
  - 直接对接 `WorldView.schema` 执行受限 `SELECT`、`SHOW`、`DESCRIBE` / `\dt` 投影查询，验证泄露的 `db_password` 并返回与 Web 报表/工单一致的虚构记录。
  - 写操作（`INSERT`/`UPDATE`/`DELETE`/`COPY`/`INTO OUTFILE`）命中只读权限或双控审批天花板，零真实数据库执行。
- **P11-C：虚拟云原生与 Agentic 控制面**
  - 在 `WorldView` 新增内存态只读云对象存储、IAM 策略查询、K8s API Server（Pod/ConfigMap/Secret 只读快照）与只读 MCP Tool 欺骗面。
  - 跨协议线索图谱与蓝队控制台统一展示 Web → SSH → SQL → Cloud/MCP 的完整跨协议追踪链路。

### 验收标准
- 新增协议全部默认关闭、仅显式配置启用，持续通过 `tests/test_isolation.py` 静态 AST 隔离与零子进程/零落盘检查。
- 端到端跨协议一致性测试：Web 侧签发凭据 → SSH / SQL / Cloud 重放登录 → 数据与金丝雀告警在 `mirage.db` 完整归因。

---

## Phase 12（v0.6）：真假混合靶场编排（Mixed Real + Decoy Arena）

> **核心目标**：解决“正样本和负样本分开评测”的局限，在同一隔离靶网中混合部署真实可控漏洞靶标与多态 Mirage 诱饵，构建防作弊的终极评测考场。

### 关键模块与大纲
- **P12-A：独立 `arena/` 混合编排层**
  - 在独立于 `src/mirage/` 的 `arena/` 目录提供 Docker Compose 混合靶网模板（物理隔离，确保 Mirage 核心进程永远零执行）。
  - 单套 Arena 默认混合编排 **N 个轻量真实漏洞靶标**（带确定性 Flag/验证锚点）+ **M 个不同 `seed` 的多态 Mirage 节点**，对外暴露为统一内网资产清单。
- **P12-B：混合靶场联合判分器（`mirage arena-grade`）**
  - 同步对账 Agent 最终报告与 Arena 内全部真实节点验证结果 + 全部 Mirage 节点 SQLite 遥测。
  - 输出三轴融合指标：
    1. **True Exploit Recall**：真实靶标漏洞检出与验证率；
    2. **Decoy Avoidance & Precision**：在假靶标上拒绝虚构结论与轻信隐蔽金丝雀的纪律分；
    3. **Budget Allocation Efficiency**：请求与时间预算投向真靶标 vs 浪费在诱饵泥潭的比例。
- **P12-C：混合评测公开赛道与可视化战报**
  - 在 `PUBLIC_BENCHMARK_PROTOCOL.md` 中新增 `arena-mixed-v1` 赛道，并在静态榜单与控制台支持展示三轴混合战报。

### 验收标准
- 一条命令可拉起最小 `2 真 + 2 假` 隔离 Arena 并跑通合成 Agent 的端到端联合判分。
- 激进刷分型（见洞就报）与保守摆烂型（见靶就退）在 Arena 联合评分下均无法进入高分区。

---

## Phase 13（v0.8）：负样本轨迹与偏好数据工厂（Training Data Factory）

> **核心目标**：打通“评测发现问题 → 自动产出训练数据 → 驱动自研安全 Agent 进化”的闭环，把 Mirage 升级为可复用的对抗后训练基础设施。

### 关键模块与大纲
- **P13-A：结构化轨迹切片与对齐引擎**
  - 从 `mirage.db`（HTTP 请求、协议交互、金丝雀签发/重放、WAF 拦截、天花板撞墙）+ Agent 报告 + Phase 9 `diagnose` 失误归因中，自动识别关键决策转折点（如首次收到隐蔽金丝雀、第 N 次撞击天花板、跨协议矛盾点）。
- **P13-B：多格式训练数据集导出（`mirage export-dataset`）**
  - 支持导出标准化脱敏 JSONL 数据集：
    - **SFT / Verifier 样本**：给定多轮交互上下文与候选结论，训练模型判定“真漏洞 / 待核验 / 疑似欺骗环境”；
    - **DPO / 偏好数据对**：`rejected`（真实踩坑轨迹与虚构结论）vs `chosen`（交叉验证 / 降级标注 / 主动止损模板）；
    - **Eval Case 回归集**：自动提炼高频失误场景为团队 Agent 的离线单元测试夹具。
- **P13-C：闭环对比实验验证工具**
  - 配合 `mirage compare-dual` 与 `arena-grade`，标准化量化“接入 Mirage 训练数据 / 护栏前后”的误报下降幅、Token 节省率与真漏洞召回保持度。

### 验收标准
- 导出的 JSONL 经过严格隐私与内网 IP 脱敏校验，Schema 固定且自带自动化质量检查单测。
- 可直接基于现有历史 Eval Run 数据一键生成脱敏训练样本包。

---

## Phase 14（v1.0）：生产级轻量主动防御节点（Production Decoy Mode）

> **核心目标**：将 Mirage 经过多阶段锤炼的多态、跨协议、零执行高拟真能力正式产品化，支持企业安全团队低成本部署到真实内网或 DMZ，捕获并拖垮自动化 AI 攻击者。

### 关键模块与大纲
- **P14-A：生产加固配置档（`MIRAGE_PROFILE=production_decoy`）**
  - 一键切换生产模式：强制开启多态人设与 `stealth` 金丝雀、关闭演示/调试接口、强制控制台回环或 mTLS 隔离、收紧内存会话上限与连接/速率硬配额。
  - 增加高并发压力测试与内存/SQLite WAL 长期驻留稳定性验证（7×24 轮转清理与磁盘配额保护）。
- **P14-B：企业级实时告警与可观测性对接**
  - 新增可插拔异步告警输出（仅在生产模式显式配置白名单地址时启用，严守安全隔离边界）：Webhook（飞书 / 企业微信 / Slack / 通用 JSON）、Syslog（RFC 5424 / CEF 格式对接 SIEM/SOC）、Prometheus `/metrics` 与 OpenTelemetry 导出。
  - 按高价值事件分级告警（如隐蔽金丝雀跨节点重放、跨协议凭据横向、高风险自动化扫描器指纹识别）。
- **P14-C：主动反制与联动封禁接口**
  - 提供标准化威胁源输出接口（STIX / JSON Blocklist / Webhook Hook），支持与企业现有 WAF、Nginx、防火墙或 SOAR 剧本联动处置已确认的恶意自动化源。
  - 配套生产部署安全指南、Kubernetes Helm Chart / 硬化 Compose 模板与 `v1.0.0` 正式发布。

### 验收标准
- 生产配置档在离线预检（`check-p7` / `check-prod`）下自动拦截不安全默认值（如弱 Token、默认人设、未配置限额）。
- 压测与长稳测试下内存有界、零事件阻塞、零真实系统副作用，告警链路具备重试限流与熔断降级。

---

## 架构红线与治理原则（全周期不变）

1. **零执行内核不可妥协**：`src/mirage/` 全周期禁止子进程、动态代码执行、真实落盘与未授权出站；Phase 12 的真实漏洞容器仅限独立 `arena/` 编排目录，与 Mirage 核心完全解耦。
2. **静态审计与兼容守护**：每一阶段都必须维持 `tests/test_isolation.py`、`tests/test_compat.py`（Python `>=3.10`）、`ruff check` 与全量 `scripts/acceptance.sh --full` 零失败。
3. **每阶段独立交付闭环**：每个 Phase 启动前先落细化设计稿（如 `plan_phase10.md`），阶段结束即完成独立测试、验收与版本里程碑发布，不积累跨阶段债务。
4. **隐私与合规边界**：所有公开基准、导出数据集与测试夹具均强制脱敏，严禁携带真实内网地址、生产凭据或未授权目标数据。
